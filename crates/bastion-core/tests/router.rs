//! Port forwarding and IPv6 clean-up against a pretend router and a pretend dynv6 on loopback.
//! One test in its own process, because the addresses are passed through the environment.

use bastion_core::{Config, Home, ddns, dnsprov, proxy::*, router};
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    sync::{Arc, Mutex},
};

#[derive(Clone, Debug)]
struct Map {
    client: String,
    port: String,
    desc: String,
    lease: String,
}

#[derive(Default)]
struct Net {
    maps: BTreeMap<String, Map>,
    external: String,
    seen: String,
    refuse_leases: bool,
    /// refusals come as "200 OK"
    polite: bool,
    prefix: String,
    aaaa: Vec<(u64, String)>,
    log: Vec<String>,
}

fn field(xml: &str, k: &str) -> String {
    xml.split(&format!("<{k}>"))
        .nth(1)
        .and_then(|r| r.split("</").next())
        .unwrap_or("")
        .to_string()
}

fn answer(n: &mut Net, method: &str, path: &str, act: &str, body: &str) -> (u16, String) {
    let ok = |s: String| {
        (
            200,
            format!("<s:Envelope><s:Body>{s}</s:Body></s:Envelope>"),
        )
    };
    let status = if n.polite { 200 } else { 500 };
    let no = |c: u32| {
        (
            status,
            format!(
                "<s:Fault><errorCode>{c}</errorCode><errorDescription>no</errorDescription></s:Fault>"
            ),
        )
    };
    let k = format!(
        "{}/{}",
        field(body, "NewExternalPort"),
        field(body, "NewProtocol")
    );
    n.log.push(if act.is_empty() {
        format!("{method} {path}")
    } else {
        format!("{act} {k}")
    });
    if path == "/igd.xml" {
        let svc = |t: &str, u: &str| {
            format!(
                "<service><serviceType>urn:schemas-upnp-org:service:{t}</serviceType><controlURL>{u}</controlURL></service>"
            )
        };
        return (
            200,
            format!(
                "<?xml version=\"1.0\"?><root><device><manufacturer>Acme</manufacturer><modelName>Box 1</modelName><serviceList>{}{}</serviceList></device></root>",
                svc("WANCommonInterfaceConfig:1", "/common"),
                svc("WANIPConnection:1", "/ctl")
            ),
        );
    }
    if path == "/ip" {
        return (200, n.seen.clone());
    }
    match act {
        "GetExternalIPAddress" => {
            return ok(format!(
                "<NewExternalIPAddress>{}</NewExternalIPAddress>",
                n.external
            ));
        }
        "GetSpecificPortMappingEntry" => {
            return match n.maps.get(&k) {
                None => no(714),
                Some(m) => ok(format!(
                    "<NewInternalPort>{}</NewInternalPort><NewInternalClient>{}</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>{}</NewPortMappingDescription><NewLeaseDuration>{}</NewLeaseDuration>",
                    m.port, m.client, m.desc, m.lease
                )),
            };
        }
        "AddPortMapping" => {
            let m = Map {
                client: field(body, "NewInternalClient"),
                port: field(body, "NewInternalPort"),
                desc: field(body, "NewPortMappingDescription"),
                lease: field(body, "NewLeaseDuration"),
            };
            if n.refuse_leases && m.lease != "0" {
                return no(725);
            }
            if n.maps.get(&k).is_some_and(|o| o.client != m.client) {
                return no(718);
            }
            n.maps.insert(k, m);
            return ok(String::new());
        }
        "DeletePortMapping" => {
            return if n.maps.remove(&k).is_some() {
                ok(String::new())
            } else {
                no(714)
            };
        }
        _ => {}
    }
    // dynv6
    if path.starts_with("/api/update") {
        if path.contains("ipv6prefix=-") {
            n.prefix.clear();
        }
        return (200, "addresses updated".into());
    }
    if path == "/api/v2/zones" {
        return (
            200,
            format!(
                "[{{\"id\":1,\"name\":\"example.org\",\"ipv6prefix\":\"{}\"}}]",
                n.prefix
            ),
        );
    }
    if path == "/api/v2/zones/1/records" {
        let v: Vec<String> = n
            .aaaa
            .iter()
            .map(|(i, d)| {
                format!("{{\"id\":{i},\"type\":\"AAAA\",\"name\":\"\",\"data\":\"{d}\"}}")
            })
            .collect();
        return (200, format!("[{}]", v.join(",")));
    }
    if method == "DELETE" {
        let id: u64 = path.rsplit('/').next().unwrap().parse().unwrap();
        n.aaaa.retain(|(i, _)| *i != id);
        return (200, String::new());
    }
    (404, String::new())
}

fn serve(net: Arc<Mutex<Net>>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let mut r = BufReader::new(s);
            let (mut line, mut len, mut act) = (String::new(), 0, String::new());
            r.read_line(&mut line).unwrap();
            loop {
                let mut h = String::new();
                r.read_line(&mut h).unwrap();
                let Some((k, v)) = h.trim().split_once(':') else {
                    break;
                };
                match k.to_lowercase().as_str() {
                    "content-length" => len = v.trim().parse().unwrap(),
                    "soapaction" => {
                        act = v
                            .trim_matches([' ', '"'])
                            .rsplit('#')
                            .next()
                            .unwrap()
                            .into()
                    }
                    _ => {}
                }
            }
            let mut body = vec![0; len];
            r.read_exact(&mut body).unwrap();
            let mut f = line.split_whitespace();
            let (m, p) = (f.next().unwrap(), f.next().unwrap());
            let (code, text) = answer(
                &mut net.lock().unwrap(),
                m,
                p,
                &act,
                &String::from_utf8_lossy(&body),
            );
            let _ = write!(
                r.get_mut(),
                "HTTP/1.1 {code} x\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                text.len()
            );
        }
    });
    port
}

#[test]
fn forwards_are_kept_and_only_our_own_are_touched() {
    let net = Arc::new(Mutex::new(Net {
        external: "203.0.113.7".into(),
        seen: "203.0.113.7".into(),
        ..Default::default()
    }));
    let port = serve(net.clone());
    // SAFETY: nothing else in this process runs yet that reads the environment
    unsafe {
        std::env::set_var("BASTION_IGD", format!("http://127.0.0.1:{port}/igd.xml"));
        std::env::set_var(
            "BASTION_DYNV6_API",
            format!("http://127.0.0.1:{port}/api/v2"),
        );
        std::env::set_var("BASTION_PCP", "[::1]:9");
    }
    let h = Home {
        root: std::env::temp_dir().join(format!("bastion-router-{}", std::process::id())),
    };
    let mut cfg = Config::default();
    cfg.ddns.ip_lookup_url = format!("http://127.0.0.1:{port}/ip");
    cfg.proxy.apps.push(App {
        name: "a".into(),
        server_name: "example.org".into(),
        upstreams: vec![Upstream {
            location: "127.0.0.1:1".into(),
            tls: false,
        }],
        load_balance: Default::default(),
        tls: Tls::Files {
            cert: "c".into(),
            key: "k".into(),
        },
        https_redirection: true,
        group: String::new(),
    });
    cfg.ports.push(
        toml::from_str("name='Game One'\nkind='both'\npublic_port=2222\ntarget='127.0.0.1:1'")
            .unwrap(),
    );
    cfg.save(&h).unwrap();
    let maps = || net.lock().unwrap().maps.clone();

    // undecided: looks, suggests, changes nothing
    assert!(router::after_change(&h, &cfg).is_none());
    let st = router::load_state(&h);
    assert!(
        st.found && st.model == "Acme Box 1" && st.rows.len() == 4,
        "{st:?}"
    );
    assert!(maps().is_empty());
    let offers = |cfg: &Config| {
        bastion_core::check::warnings(&h, cfg)
            .iter()
            .any(|i| i.fix == Some(bastion_core::check::Fix::RouterOn))
    };
    assert!(offers(&cfg));
    assert!(!router::due(&h, &cfg));

    // on: 80 belongs to somebody else, 443 was made by hand with our kind of name
    let foreign = Map {
        client: "192.168.1.9".into(),
        port: "80".into(),
        desc: "camera".into(),
        lease: "0".into(),
    };
    net.lock()
        .unwrap()
        .maps
        .insert("80/TCP".into(), foreign.clone());
    net.lock().unwrap().maps.insert(
        "443/TCP".into(),
        Map {
            client: "127.0.0.1".into(),
            port: "443".into(),
            desc: "bastion-web-443".into(),
            lease: "0".into(),
        },
    );
    cfg.router.auto = Some(true);
    cfg.save(&h).unwrap();
    assert!(router::due(&h, &cfg));
    let st = router::sync(&h).unwrap();
    let p = router::problems(&st, true);
    assert!(
        p.len() == 1 && p[0].contains("192.168.1.9 ('camera')"),
        "{p:?}"
    );
    let m = maps();
    assert_eq!(m["80/TCP"].client, "192.168.1.9");
    assert_eq!(m["443/TCP"].lease, "3600");
    assert_eq!(m["2222/UDP"].desc, "bastion-game-one-2222");
    assert!(m.contains_key("2222/TCP"));

    // the same from a router that says no with "200 OK"
    net.lock().unwrap().polite = true;
    let p = router::problems(&router::sync(&h).unwrap(), true);
    assert!(p.len() == 1 && p[0].contains("camera"), "{p:?}");

    // the router restarts: everything is put back
    net.lock().unwrap().maps.clear();
    assert!(router::sync(&h).unwrap().all_ok());
    assert_eq!(maps().len(), 4);
    // nothing to do: nothing is added again
    net.lock().unwrap().log.clear();
    router::sync(&h).unwrap();
    assert!(!net.lock().unwrap().log.iter().any(|l| l.starts_with("Add")));

    // this machine had another address before: its own forward moves along
    let mut st = router::load_state(&h);
    for m in &mut st.mine {
        m.client = "192.168.1.50".into();
    }
    std::fs::write(
        h.run_dir().join("router.json"),
        serde_json::to_string(&st).unwrap(),
    )
    .unwrap();
    for m in net.lock().unwrap().maps.values_mut() {
        m.client = "192.168.1.50".into();
    }
    assert!(router::sync(&h).unwrap().all_ok());
    assert!(maps().values().all(|m| m.client == "127.0.0.1"));

    // no leases, one port skipped, the row gone; a stranger's forward stays
    net.lock().unwrap().maps.clear();
    net.lock().unwrap().refuse_leases = true;
    router::set_port(&mut cfg, &h, "80/tcp", false).unwrap();
    assert!(router::set_port(&mut cfg, &h, "81/tcp", false).is_err());
    cfg.ports.clear();
    cfg.save(&h).unwrap();
    assert!(router::sync(&h).unwrap().all_ok());
    let m = maps();
    assert_eq!(m.keys().collect::<Vec<_>>(), ["443/TCP"]);
    assert_eq!(m["443/TCP"].lease, "0");
    net.lock().unwrap().maps.insert("80/TCP".into(), foreign);

    // behind CG-NAT it says so
    net.lock().unwrap().external = "100.70.1.2".into();
    let st = router::sync(&h).unwrap();
    assert!(st.unreachable().unwrap().contains("CG-NAT"));

    // off: ours go, the camera stays
    cfg.router.auto = Some(false);
    cfg.save(&h).unwrap();
    router::sync(&h).unwrap();
    assert_eq!(maps().keys().collect::<Vec<_>>(), ["80/TCP"]);
    assert!(router::load_state(&h).mine.is_empty() && !offers(&cfg));

    // ---- dynamic DNS with IPv6 switched off
    cfg.dns_accounts.push(dnsprov::Account {
        name: "d".into(),
        kind: dnsprov::Provider::from_kind("dynv6", "t").unwrap(),
    });
    cfg.ddns
        .entries
        .push(toml::from_str("name='home'\nhost='example.org'\naccount='d'\nipv4=true").unwrap());
    {
        let mut n = net.lock().unwrap();
        n.prefix = "2001:db8:1::/64".into();
        n.aaaa = vec![(5, "2001:db8:1::5".into()), (6, "2001:db8:9::9".into())];
    }
    let e = cfg.ddns.entries[0].clone();
    let mut s = ddns::State::new();
    // a plain round only reports
    let r = ddns::run_entry(&h, &cfg, &e, false, &mut s);
    assert!(r.ok && r.stray.contains("2001:db8:1::/64"), "{r:?}");
    assert_eq!(net.lock().unwrap().aaaa.len(), 2);
    // switched off a moment ago: what Bastion published goes, the unknown one is reported
    let old = s.get_mut("home").unwrap();
    old.prefix = "2001:db8:1::/64".into();
    old.ipv6 = "2001:db8:1::5".into();
    let r = ddns::run_entry(&h, &cfg, &e, false, &mut s);
    assert!(r.message.contains("removed IPv6 2001:db8:1::/64"), "{r:?}");
    assert_eq!(r.stray, "2001:db8:9::9");
    assert!(net.lock().unwrap().prefix.is_empty());
    let fix = bastion_core::check::Fix::ClearV6 {
        entry: "home".into(),
    };
    let has = || {
        bastion_core::check::warnings(&h, &cfg)
            .iter()
            .any(|i| i.fix.as_ref() == Some(&fix))
    };
    assert!(has());
    bastion_core::check::after(&h, &cfg, &fix).unwrap();
    assert!(net.lock().unwrap().aaaa.is_empty() && !has());

    // ---- left to Bastion, with a router that cannot be asked about IPv6: nothing may stay
    let mut st = router::load_state(&h);
    st.external = "203.0.113.7".into();
    st.v6 = router::V6::Manual;
    std::fs::write(
        h.run_dir().join("router.json"),
        serde_json::to_string(&st).unwrap(),
    )
    .unwrap();
    {
        let mut n = net.lock().unwrap();
        n.prefix = "2001:db8:7::/64".into();
        n.aaaa = vec![(8, "2001:db8:7::7".into())];
    }
    cfg.ddns.entries[0].ipv6 = ddns::V6Mode::Auto;
    let e = cfg.ddns.entries[0].clone();
    let r = ddns::run_entry(&h, &cfg, &e, false, &mut ddns::State::new());
    assert!(
        r.ok && r.stray.is_empty() && r.v6_note.starts_with("not published"),
        "{r:?}"
    );
    let n = net.lock().unwrap();
    assert!(n.prefix.is_empty() && n.aaaa.is_empty());
    drop(n);
    let _ = std::fs::remove_dir_all(&h.root);
}

#[test]
fn router_answers_are_read_with_care() {
    let route = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
                 wg0\t00000000\t0100000A\t0003\t0\t0\t600\t00000000\n\
                 eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\n\
                 eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\n";
    assert_eq!(
        router::parse_gateway(route).unwrap().to_string(),
        "192.168.1.1"
    );
    assert_eq!(
        router::ssdp_location("HTTP/1.1 200 OK\r\nLocation: http://192.168.1.1:1900/igd.xml\r\n"),
        Some("http://192.168.1.1:1900/igd.xml".into())
    );
    let svc = |t: &str, u: &str| {
        format!(
            "<service><serviceType>urn:schemas-upnp-org:service:{t}</serviceType><controlURL>{u}</controlURL></service>"
        )
    };
    let xml = format!(
        "<root><URLBase>http://10.9.9.9/</URLBase><modelName>R&amp;D \x1b[31m</modelName>{}{}{}{}</root>",
        svc("WANPPPConnection:1", "ppp"),
        svc("WANIPConnection:2", "http://10.9.9.9/evil"),
        svc("WANIPConnection:1", "/ctl?x=1&amp;y=2"),
        svc("WANIPv6FirewallControl:1", "/v6"),
    );
    let d = router::parse_description("http://192.168.1.1:1900/igd.xml", &xml);
    assert_eq!(d.model, "R&D [31m");
    let urls: Vec<&str> = d.wan.iter().map(|c| c.url.as_str()).collect();
    assert_eq!(
        urls,
        [
            "http://192.168.1.1:1900/ctl?x=1&y=2",
            "http://192.168.1.1:1900/ppp"
        ]
    );
    assert_eq!(d.v6.unwrap().url, "http://192.168.1.1:1900/v6");

    let bad = |e: &str, p: &str| router::unreachable(e, p).unwrap_or_default();
    assert!(bad("192.168.0.2", "").contains("another router"));
    assert!(bad("100.64.0.1", "").contains("CG-NAT"));
    assert!(bad("0.0.0.0", "").contains("no IPv4 address"));
    assert!(bad("203.0.113.1", "198.51.100.1").contains("in between"));
    assert!(bad("203.0.113.1", "203.0.113.1").is_empty());
    assert!(bad("100.128.0.1", "").is_empty());

    let m = router::pcp_map([7; 12], 443, false, "2001:db8::1".parse().unwrap());
    assert_eq!((m.len(), m[12], &m[16..20]), (36, 6, &[1, 187, 1, 187][..]));
}
