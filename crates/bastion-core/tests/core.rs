use bastion_core::{Config, Home, l4::*, proxy::*, wg::*};

fn home() -> Home {
    Home {
        root: std::env::temp_dir().join("bastion-test-home"),
    }
}

#[test]
fn rpxy_config_is_valid_toml_and_shaped_right() {
    let mut c = ProxyConfig::default();
    c.acme_email = "a@b.c".into();
    c.apps.push(App {
        name: "my app!".into(),
        server_name: "example.org".into(),
        upstreams: vec![Upstream {
            location: "127.0.0.1:3000".into(),
            tls: false,
        }],
        load_balance: LoadBalance::RoundRobin,
        tls: Tls::Acme,
        https_redirection: true,
        group: String::new(),
    });
    assert!(c.validate().is_empty());
    let s = c.render(&home());
    let v: toml::Value = toml::from_str(&s).unwrap_or_else(|e| panic!("{e}\n{s}"));
    assert_eq!(
        v["apps"]["my_app_"]["server_name"].as_str(),
        Some("example.org")
    );
    assert_eq!(v["apps"]["my_app_"]["tls"]["acme"].as_bool(), Some(true));
    assert_eq!(
        v["apps"]["my_app_"]["reverse_proxy"][0]["upstream"][0]["location"].as_str(),
        Some("127.0.0.1:3000")
    );
    assert!(v["experimental"]["acme"]["email"].as_str().is_some());
}

#[test]
fn acme_without_email_is_rejected() {
    let mut c = ProxyConfig::default();
    c.apps.push(App {
        name: "a".into(),
        server_name: "x".into(),
        upstreams: vec![Upstream {
            location: "h:1".into(),
            tls: false,
        }],
        load_balance: LoadBalance::None,
        tls: Tls::Acme,
        https_redirection: true,
        group: String::new(),
    });
    assert!(!c.validate().is_empty());
}

#[test]
fn l4_config_renders() {
    let mut c = L4Config::default();
    c.routes.push(Route {
        name: "ssh".into(),
        protocol: Proto::Ssh,
        targets: vec!["10.0.0.2:22".into()],
        load_balance: L4Balance::None,
        server_names: vec![],
        alpn: vec![],
        group: String::new(),
    });
    c.routes.push(Route {
        name: "web".into(),
        protocol: Proto::Tls,
        targets: vec!["127.0.0.1:443".into()],
        load_balance: L4Balance::SourceIp,
        server_names: vec!["a.example".into()],
        alpn: vec!["h2".into()],
        group: String::new(),
    });
    let v: toml::Value = toml::from_str(&c.render(None)).unwrap();
    assert_eq!(
        v["protocols"]["web"]["server_names"][0].as_str(),
        Some("a.example")
    );
    assert_eq!(v["protocols"]["ssh"]["protocol"].as_str(), Some("ssh"));
}

#[test]
fn wireguard_keys_and_clients() {
    let (sk, pk) = gen_keypair();
    assert_eq!(public_from_private(&sk).unwrap(), pk);
    let mut i = Interface::new("wg0", "10.8.0.1/24", 51820, "vpn.example.org:51820");
    let c1 = i.add_client("phone").unwrap();
    let _ = i.add_client("laptop").unwrap();
    assert_eq!(i.peers[0].allowed_ips, "10.8.0.2/32");
    assert_eq!(i.peers[1].allowed_ips, "10.8.0.3/32");
    assert!(
        c1.contains("Endpoint = vpn.example.org:51820") && c1.contains("Address = 10.8.0.2/24")
    );
    assert!(i.render_server().contains("AllowedIPs = 10.8.0.3/32"));
    assert!(!qr_text(&c1).unwrap().is_empty());
}

#[test]
fn config_roundtrip() {
    let h = Home {
        root: std::env::temp_dir().join(format!("bastion-rt-{}", std::process::id())),
    };
    let mut c = Config::default();
    c.wireguard
        .interfaces
        .push(Interface::new("wg0", "10.8.0.1/24", 51820, ""));
    c.save(&h).unwrap();
    let back = Config::load(&h).unwrap();
    assert_eq!(
        back.wireguard.interfaces[0].private_key,
        c.wireguard.interfaces[0].private_key
    );
    let _ = std::fs::remove_dir_all(&h.root);
}

#[test]
fn nameserver_zone_renders() {
    use bastion_core::nameserver::*;
    let mut z = Zone::new("Example.org.", "", "");
    z.records.push(Rec {
        name: "@".into(),
        rtype: RType::A,
        value: "203.0.113.7".into(),
        ttl: 0,
    });
    z.records.push(Rec {
        name: "www".into(),
        rtype: RType::Cname,
        value: "@".into(),
        ttl: 300,
    });
    z.records.push(Rec {
        name: "@".into(),
        rtype: RType::Mx,
        value: "10 mail".into(),
        ttl: 0,
    });
    z.records.push(Rec {
        name: "@".into(),
        rtype: RType::Txt,
        value: "v=spf1 mx -all".into(),
        ttl: 0,
    });
    z.bump_serial();
    assert!(z.serial >= 2026010100, "serial {}", z.serial);
    let s = z.render();
    assert!(
        s.contains("@ IN SOA ns1.example.org. hostmaster.example.org."),
        "{s}"
    );
    assert!(s.contains("www 300 IN CNAME example.org."), "{s}");
    assert!(s.contains("@ 3600 IN MX 10 mail.example.org."), "{s}");
    assert!(s.contains("\"v=spf1 mx -all\""), "{s}");
    let before = z.serial;
    z.bump_serial();
    assert_eq!(z.serial, before + 1);
    assert!(
        Rec {
            name: "@".into(),
            rtype: RType::Cname,
            value: "x".into(),
            ttl: 0
        }
        .validate()
        .is_err()
    );
    assert!(
        Rec {
            name: "a".into(),
            rtype: RType::A,
            value: "nope".into(),
            ttl: 0
        }
        .validate()
        .is_err()
    );
}

#[test]
fn install_names_follow_the_arch_scheme() {
    use bastion_core::{
        install::{Source, parse},
        service::Service,
    };
    assert_eq!(parse("girust"), Some((Service::Girust, Source::Release)));
    assert_eq!(parse("girust-git"), Some((Service::Girust, Source::Git)));
    assert_eq!(parse("rpxy-l4-git"), Some((Service::RpxyL4, Source::Git)));
    assert_eq!(parse("rpxy-l4"), Some((Service::RpxyL4, Source::Release)));
    assert_eq!(parse("nope-git"), None);
}

#[test]
fn release_picker_prefers_static_builds_and_skips_prereleases_unless_allowed() {
    use bastion_core::install::pick_asset;
    let rel = serde_json::json!([
        {"tag_name":"v0.3.0-pre","prerelease":true,"draft":false,"assets":[
            {"name":"girust-aarch64-unknown-linux-musl.tar.gz","browser_download_url":"https://x/pre-arm"},
            {"name":"girust-x86_64-unknown-linux-musl.tar.gz","browser_download_url":"https://x/pre-x86"},
            {"name":"girust-x86_64-unknown-linux-musl.tar.gz.sha256","browser_download_url":"https://x/pre-x86.sha256"},
            {"name":"SHA256SUMS","browser_download_url":"https://x/sums"}]},
        {"tag_name":"v0.2.0","prerelease":false,"draft":false,"assets":[
            {"name":"girust-x86_64-unknown-linux-gnu.tar.gz","browser_download_url":"https://x/gnu"},
            {"name":"girust-x86_64-unknown-linux-musl.tar.gz","browser_download_url":"https://x/musl"}]},
    ]);
    let a = pick_asset(&rel, "x86_64", "girust", true).unwrap();
    assert_eq!(
        (a.tag.as_str(), a.url.as_str()),
        ("v0.3.0-pre", "https://x/pre-x86")
    );
    assert_eq!(a.sha_url.as_deref(), Some("https://x/pre-x86.sha256"));
    let a = pick_asset(&rel, "aarch64", "girust", true).unwrap();
    assert_eq!(a.sha_url, None);
    assert_eq!(a.url, "https://x/pre-arm");
    // stable only: falls back to the older release, and prefers musl over gnu
    let a = pick_asset(&rel, "x86_64", "girust", false).unwrap();
    assert_eq!(
        (a.tag.as_str(), a.url.as_str()),
        ("v0.2.0", "https://x/musl")
    );
    // no aarch64 build in the stable release
    assert!(pick_asset(&rel, "aarch64", "girust", false).is_none());
}

#[test]
fn girust_config_renders_and_wires_the_proxy() {
    use bastion_core::{Config, Home, girust};
    let h = Home {
        root: "/tmp/bst-test".into(),
    };
    let mut cfg = Config::default();
    cfg.girust.domain = "git.example.org".into();
    cfg.girust.ssh_port = 2222;
    cfg.proxy.acme_email = "me@example.org".into();
    assert!(girust::sync_proxy(&mut cfg));
    let app = cfg.proxy.apps.iter().find(|a| a.name == "girust").unwrap();
    assert_eq!(app.server_name, "git.example.org");
    assert_eq!(app.upstreams[0].location, "127.0.0.1:3000");
    let toml = cfg.girust.render(&h, &cfg);
    assert!(
        toml.contains("public_base_url = \"https://git.example.org\""),
        "{toml}"
    );
    assert!(toml.contains("trusted_proxies"));
    assert!(toml.contains("ssh_port = 2222"));
    assert!(toml.contains("data_dir = \"/tmp/bst-test/girust/data\""));
    assert!(toml.parse::<toml::Table>().is_ok());
    // clearing the domain removes the proxy site again
    cfg.girust.domain.clear();
    assert!(girust::sync_proxy(&mut cfg));
    assert!(cfg.proxy.apps.iter().all(|a| a.name != "girust"));
    let mut bad = cfg.girust.clone();
    bad.signup = "maybe".into();
    bad.ssh_port = bad.port;
    assert_eq!(bad.validate().len(), 2);
}

#[test]
fn program_names_inside_release_archives() {
    // real rpxy archives hold `rpxy-x86_64-unknown-linux-musl`, not `rpxy`
    use bastion_core::install::is_program;
    assert!(is_program("rpxy-x86_64-unknown-linux-musl", "rpxy"));
    assert!(is_program("girust", "girust"));
    assert!(!is_program("rpxy-x86_64-unknown-linux-musl.sha256", "rpxy"));
    assert!(!is_program("README.md", "rpxy"));
}

fn iface(name: &str, state: &str, addrs: &[&str]) -> bastion_core::netinfo::Iface {
    bastion_core::netinfo::Iface {
        name: name.into(),
        up: state != "down",
        state: state.into(),
        mac: String::new(),
        mtu: 1500,
        addrs: addrs.iter().map(|s| s.to_string()).collect(),
        rx: 0,
        tx: 0,
    }
}

#[test]
fn interface_filters_work_like_grep_on_ip_br_a() {
    use bastion_core::{
        filter::{compile, ip_br_line, visible},
        ui::IfaceView,
    };
    let all = [
        iface("lo", "unknown", &["127.0.0.1/8", "::1/128"]),
        iface("eth0", "up", &["192.168.1.5/24", "fe80::1/64"]),
        iface("br-1a2b3c", "up", &["172.18.0.1/16"]),
        iface("docker0", "down", &["172.17.0.1/16"]),
        iface("veth9f", "up", &[]),
        iface("wt0", "unknown", &["100.64.0.2/16"]),
    ];
    let names = |spec: &str, v: &IfaceView| -> Vec<String> {
        let g = compile(spec).unwrap();
        all.iter()
            .filter(|i| visible(i, v, &g))
            .map(|i| i.name.clone())
            .collect()
    };
    let none = IfaceView::default();
    assert_eq!(names("", &none).len(), 6);
    // only the 172.x.x.x ones
    assert_eq!(names(r"172\.", &none), ["br-1a2b3c", "docker0"]);
    // hide br- and veth with real grep syntax
    assert_eq!(
        names("grep -v '^br-' | grep -v veth", &none),
        ["lo", "eth0", "docker0", "wt0"]
    );
    // bare alternation is still a regex
    assert_eq!(names("^eth|^wt", &none), ["eth0", "wt0"]);
    assert_eq!(names("-vi DOWN", &none).len(), 5);
    assert_eq!(names("-F 172.17", &none), ["docker0"]);
    // presets
    let v = IfaceView {
        hide_bridges: true,
        hide_veth: true,
        hide_loopback: true,
        ..none.clone()
    };
    assert_eq!(names("", &v), ["eth0", "wt0"]);
    assert!(compile("grep").is_err() && compile("(").is_err() && compile("-z x").is_err());
    assert!(ip_br_line(&all[1]).starts_with("eth0"));
    assert!(ip_br_line(&all[1]).contains("UP"));
}

#[test]
fn listening_ports_merge_v4_v6_and_link_local_on_one_line() {
    use bastion_core::netinfo::{Family, Listener, group_listeners};
    let l = |proto, addr: &str, port, p: &str| Listener {
        proto,
        addr: addr.parse().unwrap(),
        port,
        process: p.into(),
    };
    let ls = vec![
        l("tcp", "0.0.0.0", 22, "sshd"),
        l("tcp", "::", 22, ""),
        l("tcp", "127.0.0.1", 631, "cupsd"),
        l("tcp", "::1", 631, ""),
        l("udp", "fe80::1", 546, "dhcpcd"),
        l("udp", "192.168.1.5", 546, ""),
    ];
    let both = group_listeners(&ls, Family::Both, false);
    assert_eq!(both.len(), 3);
    assert_eq!(
        (
            both[0].port,
            both[0].bound().as_str(),
            both[0].stack().as_str()
        ),
        (22, "all interfaces", "4 6")
    );
    assert_eq!(both[0].process, "sshd");
    assert!(both[0].exposed());
    assert_eq!(both[1].bound(), "192.168.1.5, fe80::1");
    assert_eq!(both[2].bound(), "127.0.0.1, ::1");
    assert!(!both[2].exposed());
    let v4 = group_listeners(&ls, Family::V4, false);
    assert_eq!(v4[0].bound(), "all IPv4");
    assert_eq!(v4[2].bound(), "127.0.0.1");
    let v6 = group_listeners(&ls, Family::V6, true);
    assert_eq!(v6.len(), 1);
    assert_eq!(v6[0].bound(), "all IPv6");
}

#[test]
fn ui_config_roundtrips_with_defaults() {
    let cfg: bastion_core::Config = toml::from_str("").unwrap();
    assert_eq!(cfg.ui.theme, "dark");
    let cfg: bastion_core::Config =
        toml::from_str("[ui]\ntheme=\"light\"\n[ui.interfaces]\nhide_veth=true\ngrep=\"172\"\n[ui.ports]\nfamily=\"v4\"\n").unwrap();
    assert!(cfg.ui.interfaces.hide_veth);
    assert_eq!(cfg.ui.ports.family, bastion_core::netinfo::Family::V4);
    let back = toml::to_string_pretty(&cfg).unwrap();
    assert!(back.contains("family = \"v4\""));
}

#[test]
fn dns_accounts_and_ddns_roundtrip_through_toml() {
    use bastion_core::{ddns::V6Mode, dnsprov::Provider};
    let cfg: bastion_core::Config = toml::from_str(
        r#"
[[dns_accounts]]
name = "home"
provider = "dynv6"
token = "abc"

[[dns_accounts]]
name = "mine"
provider = "command"
command = "echo hi"

[ddns]
interval_secs = 120
ip_lookup_url = "https://example.org/ip"

[[ddns.entries]]
name = "main"
host = "x.dynv6.net"
account = "home"
ipv4 = true
ipv6 = "prefix"
"#,
    )
    .unwrap();
    assert_eq!(
        cfg.dns_accounts[0].kind,
        Provider::Dynv6 {
            token: "abc".into()
        }
    );
    assert_eq!(cfg.ddns.entries[0].ipv6, V6Mode::Prefix);
    assert!(cfg.ddns.entries[0].enabled);
    let back: bastion_core::Config =
        toml::from_str(&toml::to_string_pretty(&cfg).unwrap()).unwrap();
    assert_eq!(
        back.dns_accounts[1].kind,
        Provider::Command {
            command: "echo hi".into()
        }
    );
    assert_eq!(back.ddns.interval_secs, 120);
    assert!(cfg.ddns.entries[0].validate().is_ok());
}

#[test]
fn ipv6_network_math() {
    use bastion_core::netinfo::network_of;
    let ip: std::net::Ipv6Addr = "2a02:12ab:34c:ef:1234:5678:9abc:def0".parse().unwrap();
    assert_eq!(network_of(ip, 64), "2a02:12ab:34c:ef::/64");
    assert_eq!(network_of(ip, 56), "2a02:12ab:34c::/56");
}

#[test]
fn csr_is_valid_pkcs10_signed_with_the_cert_key() {
    use bastion_core::acme::csr_der;
    use p256::ecdsa::{Signature, SigningKey, signature::Verifier};
    use x509_cert::{
        der::{Decode, Encode},
        request::CertReq,
    };
    let key = SigningKey::random(&mut rand_core::OsRng);
    let names = vec!["example.org".to_string(), "*.example.org".to_string()];
    let der = csr_der(&key, &names).unwrap();
    let req = CertReq::from_der(&der).expect("parses as a certification request");
    let info = req.info.to_der().unwrap();
    let sig = Signature::from_der(req.signature.raw_bytes()).unwrap();
    key.verifying_key()
        .verify(&info, &sig)
        .expect("signature verifies");
    let s = String::from_utf8_lossy(&der).into_owned();
    assert!(s.contains("example.org") && s.contains("*.example.org"));
    assert_eq!(req.info.attributes.len(), 1); // the SAN extension request
}

#[test]
fn certificate_entries_validate_cover_and_schedule() {
    use bastion_core::{Home, acme::CertEntry};
    let mk = |domains: &[&str]| CertEntry {
        name: "main".into(),
        domains: domains.iter().map(|s| s.to_string()).collect(),
        ca: "letsencrypt".into(),
        directory: String::new(),
        ca_file: String::new(),
        eab_kid: String::new(),
        eab_hmac_key: String::new(),
        email: "me@example.org".into(),
        account: "home".into(),
        propagation_secs: 30,
        enabled: true,
        auto: false,
        group: String::new(),
    };
    let e = mk(&["example.org", "*.example.org"]);
    assert!(e.validate().is_ok());
    assert!(e.covers("example.org") && e.covers("www.example.org") && e.covers("EXAMPLE.org"));
    assert!(
        !e.covers("a.b.example.org"),
        "a wildcard covers one label only"
    );
    assert!(!e.covers("example.com"));
    assert!(mk(&["a.*.example.org"]).validate().is_err());
    assert!(mk(&["localhost"]).validate().is_err());
    assert!(mk(&[]).validate().is_err());
    let mut bad = mk(&["example.org"]);
    bad.ca = "custom".into();
    assert!(bad.validate().is_err(), "custom CA needs a directory");
    // nothing issued yet: due now
    let h = Home {
        root: std::env::temp_dir().join("bst-acme-test-none"),
    };
    assert!(bastion_core::acme::due(&h, &e, 1_000_000));
}

#[test]
fn managed_cert_renders_file_paths_in_rpxy_config() {
    use bastion_core::proxy::{App, ProxyConfig, Tls, Upstream};
    let h = bastion_core::Home {
        root: "/x/home".into(),
    };
    let mut p = ProxyConfig::default();
    p.apps.push(App {
        name: "blog".into(),
        server_name: "blog.example.org".into(),
        upstreams: vec![Upstream {
            location: "127.0.0.1:3000".into(),
            tls: false,
        }],
        tls: Tls::Managed {
            cert: "main".into(),
        },
        load_balance: Default::default(),
        https_redirection: true,
        group: String::new(),
    });
    let out = p.render(&h);
    assert!(
        out.contains("/x/home/acme/certs/main/fullchain.pem"),
        "{out}"
    );
    assert!(out.contains("/x/home/acme/certs/main/privkey.pem"));
    assert!(!out.contains("acme = true"));
    assert!(!out.contains("[experimental.acme]"));
}

#[test]
fn renewal_window_is_a_third_of_short_lifetimes() {
    use bastion_core::acme::{CertEntry, Meta, due};
    let dir = std::env::temp_dir().join(format!("bst-due-{}", std::process::id()));
    let h = bastion_core::Home { root: dir.clone() };
    let e = CertEntry {
        name: "m".into(),
        domains: vec!["example.org".into()],
        ca: "letsencrypt".into(),
        directory: String::new(),
        ca_file: String::new(),
        eab_kid: String::new(),
        eab_hmac_key: String::new(),
        email: "a@b.c".into(),
        account: "x".into(),
        propagation_secs: 1,
        enabled: true,
        auto: false,
        group: String::new(),
    };
    std::fs::create_dir_all(e.dir(&h)).unwrap();
    std::fs::write(e.cert_path(&h), "x").unwrap();
    std::fs::write(e.key_path(&h), "x").unwrap();
    let day = 86400u64;
    let write = |issued: u64, not_after: u64| {
        let m = Meta {
            ok: true,
            tried: issued,
            issued,
            not_after,
            message: "issued".into(),
            domains: e.domains.clone(),
            ca: e.ca.clone(),
            failures: 0,
        };
        std::fs::write(
            e.dir(&h).join("meta.json"),
            serde_json::to_string(&m).unwrap(),
        )
        .unwrap();
    };
    let t0 = 1_000_000_000u64;
    write(t0, t0 + 90 * day);
    assert!(!due(&h, &e, t0 + 10 * day));
    assert!(due(&h, &e, t0 + 61 * day));
    write(t0, t0 + 6 * day); // 6-day certificate: renew after day 4, not immediately
    assert!(!due(&h, &e, t0 + 3 * day));
    assert!(due(&h, &e, t0 + 5 * day));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn systemd_unit_runs_the_daemon_with_this_home() {
    let h = bastion_core::Home {
        root: "/srv/bst".into(),
    };
    let u = bastion_core::daemon::unit_text(&h, std::path::Path::new("/usr/bin/bastion"), None);
    assert!(u.contains("ExecStart=/usr/bin/bastion --home /srv/bst daemon run"));
    assert!(u.contains("WantedBy=default.target"));
    assert!(u.contains("Restart=on-failure"));
    let s =
        bastion_core::daemon::unit_text(&h, std::path::Path::new("/usr/bin/bastion"), Some("1000"));
    assert!(!u.contains("User=") && s.contains("User=1000\n") && s.contains("KillMode=process"));
    assert!(s.contains("WantedBy=multi-user.target"));
}

#[test]
fn meminfo_and_swaps_parse() {
    use bastion_core::sysinfo::{parse_meminfo, parse_swaps};
    let (t, u, st, sf) = parse_meminfo(
        "MemTotal:       16000000 kB\nMemFree:         1000000 kB\nMemAvailable:   12000000 kB\nSwapTotal:       4000000 kB\nSwapFree:        3000000 kB\n",
    );
    assert_eq!(t, 16_000_000 * 1024);
    assert_eq!(u, 4_000_000 * 1024);
    assert_eq!((st, sf), (4_000_000 * 1024, 3_000_000 * 1024));
    let s = parse_swaps(
        "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n/dev/zram0                              partition\t8000000\t\t1000000\t\t100\n/swapfile                               file\t\t2000000\t\t0\t\t-2\n",
    );
    assert_eq!(s.len(), 2);
    assert_eq!(
        s[0],
        ("/dev/zram0".to_string(), 8_000_000 * 1024, 1_000_000 * 1024)
    );
}

#[test]
fn empty_proxies_refuse_to_start_with_advice_and_girust_listens_everywhere() {
    use bastion_core::service::Service;
    let h = home();
    let cfg = bastion_core::Config::default();
    assert!(
        Service::Rpxy
            .nothing_to_serve(&h, &cfg)
            .unwrap()
            .contains("HTTP proxy")
    );
    assert!(
        Service::RpxyL4
            .nothing_to_serve(&h, &cfg)
            .unwrap()
            .contains("L4 proxy")
    );
    assert!(Service::Girust.nothing_to_serve(&h, &cfg).is_none());
    assert_eq!(cfg.girust.host, "0.0.0.0");
}

#[test]
fn l4_in_front_moves_rpxy_off_the_public_port() {
    let mut cfg = bastion_core::Config::default();
    cfg.l4.front = true;
    cfg.l4.rpxy_port = 8443;
    let h = bastion_core::Home { root: "/x".into() };
    let l4 = cfg.l4.render(Some(cfg.proxy.listen_port_tls));
    assert!(l4.contains("listen_port = 443"), "{l4}");
    assert!(l4.contains("tcp_target = [\"127.0.0.1:8443\"]"));
    assert!(
        !l4.contains("send_proxy_protocol"),
        "rpxy does not expect PROXY headers here"
    );
    let mut p = cfg.proxy.clone();
    p.apps.push(bastion_core::proxy::App {
        name: "a".into(),
        server_name: "a.example.org".into(),
        upstreams: vec![bastion_core::proxy::Upstream {
            location: "127.0.0.1:1".into(),
            tls: false,
        }],
        tls: bastion_core::proxy::Tls::Files {
            cert: "c".into(),
            key: "k".into(),
        },
        load_balance: Default::default(),
        https_redirection: true,
        group: String::new(),
    });
    let r = p.render_for(&h, Some(8443));
    assert!(
        r.contains("listen_port_tls = 8443") && r.contains("public_https_port = 443"),
        "{r}"
    );
    // not in front: unchanged behaviour
    let plain = p.render(&h);
    assert!(plain.contains("listen_port_tls = 443") && !plain.contains("public_https_port"));
}

#[test]
fn ddns_resend_after_editing_an_entry() {
    use bastion_core::ddns::{EntryState, State};
    let st: State = [(
        "a".to_string(),
        EntryState {
            ok: true,
            fingerprint: "x".into(),
            ..Default::default()
        },
    )]
    .into();
    let back: State = serde_json::from_str(&serde_json::to_string(&st).unwrap()).unwrap();
    assert_eq!(back["a"].fingerprint, "x");
}

#[test]
fn old_saved_girust_loopback_is_upgraded_but_a_chosen_one_is_kept() {
    let dir = std::env::temp_dir().join(format!("bst-host-{}", std::process::id()));
    let h = bastion_core::Home { root: dir.clone() };
    h.ensure().unwrap();
    let write = |extra: &str| {
        std::fs::write(
            h.config_file(),
            format!("[girust]\nhost = \"127.0.0.1\"\nport = 3000\nsignup = \"closed\"\n{extra}"),
        )
        .unwrap()
    };
    write("");
    assert_eq!(
        bastion_core::Config::load(&h).unwrap().girust.host,
        "0.0.0.0"
    );
    write("host_chosen = true\n");
    assert_eq!(
        bastion_core::Config::load(&h).unwrap().girust.host,
        "127.0.0.1"
    );
    let _ = std::fs::remove_dir_all(dir);
}

fn ex(
    name: &str,
    kind: bastion_core::ports::Kind,
    port: u16,
    target: &str,
    host: &str,
) -> bastion_core::ports::Expose {
    bastion_core::ports::Expose {
        name: name.into(),
        kind,
        public_port: port,
        target: target.into(),
        hostname: host.into(),
        enabled: true,
        auto: false,
        until: 0,
        site: Default::default(),
        group: String::new(),
    }
}

#[test]
fn ports_become_sites_instances_and_sni_routes() {
    use bastion_core::ports::{Kind, Verdict, effective_l4, effective_proxy, plan};
    let h = home();
    let mut cfg = bastion_core::Config::default();
    cfg.ports = vec![
        ex("blog", Kind::Web, 0, "127.0.0.1:2368", "Blog.Example.org"),
        ex("ssh", Kind::Tcp, 2222, "10.0.0.2:22", ""),
        ex("wg", Kind::Udp, 51820, "127.0.0.1:51822", ""),
        ex("wg-tcp", Kind::Tcp, 51820, "127.0.0.1:51821", ""),
        ex("clash", Kind::Tcp, 2222, "10.0.0.3:22", ""),
        ex("p80", Kind::Tcp, 80, "10.0.0.3:22", ""),
        ex("nohost", Kind::Web, 0, "127.0.0.1:1", ""),
        ex("badtarget", Kind::Tcp, 9000, "nonsense", ""),
        ex("mail", Kind::Tcp, 443, "10.0.0.5:993", "mail.example.org"),
    ];
    cfg.ports[2].enabled = true;
    let p = plan(&h, &cfg);
    assert_eq!(p.verdicts[0], Verdict::Web { https: false });
    assert_eq!(p.verdicts[1], Verdict::Port(2222));
    assert_eq!(p.verdicts[2], Verdict::Port(51820));
    assert_eq!(p.verdicts[3], Verdict::Port(51820));
    assert!(matches!(&p.verdicts[4], Verdict::Bad(m) if m.contains("already taken")));
    assert!(matches!(&p.verdicts[5], Verdict::Bad(m) if m.contains("HTTP proxy")));
    assert!(matches!(&p.verdicts[6], Verdict::Bad(m) if m.contains("hostname")));
    assert!(matches!(&p.verdicts[7], Verdict::Bad(m) if m.contains("host:port")));
    // the HTTPS port can only be shared when L4 is in front
    assert!(matches!(&p.verdicts[8], Verdict::Bad(m) if m.contains("In front")));
    assert_eq!(p.instances.len(), 2);
    let wg = p.instances.iter().find(|i| i.port == 51820).unwrap();
    assert!(wg.tcp.is_some() && wg.udp.is_some());
    let r = wg.render();
    assert!(
        r.contains("listen_port = 51820") && r.contains("tcp_target") && r.contains("udp_target")
    );
    let px = effective_proxy(&h, &cfg);
    assert_eq!(px.apps.len(), 1);
    assert_eq!(px.apps[0].server_name, "blog.example.org");
    assert!(cfg.proxy.apps.is_empty(), "manual list is untouched");

    cfg.l4.front = true;
    let p = plan(&h, &cfg);
    assert_eq!(p.verdicts[8], Verdict::Shared);
    let l4 = effective_l4(&h, &cfg);
    assert_eq!(l4.routes.len(), 1);
    assert_eq!(l4.routes[0].server_names, vec!["mail.example.org"]);
    // config round-trips
    let t = toml::to_string(&cfg).unwrap();
    let back: bastion_core::Config = toml::from_str(&t).unwrap();
    assert_eq!(back.ports.len(), cfg.ports.len());
}

#[test]
fn self_update_picks_by_channel_and_compares_versions() {
    use bastion_core::selfupdate::{choose, is_newer, sum_for};
    assert!(is_newer("v0.10.0", "0.9.9") && is_newer("v1.0", "0.9.0"));
    assert!(!is_newer("v0.9.0", "0.9.0") && !is_newer("v0.8.2", "0.9.0"));
    let rel = |tag: &str, pre: bool| {
        serde_json::json!({
            "tag_name": tag, "prerelease": pre, "draft": false,
            "assets": [
                {"name": format!("bastion-{tag}-linux-x86_64.tar.gz"), "browser_download_url": format!("https://example.test/dl/{tag}/bastion-{tag}-linux-x86_64.tar.gz")},
                {"name": format!("bastion-{tag}-linux-aarch64.tar.gz"), "browser_download_url": format!("https://example.test/dl/{tag}/bastion-{tag}-linux-aarch64.tar.gz")},
                {"name": "SHA256SUMS", "browser_download_url": format!("https://example.test/dl/{tag}/SHA256SUMS")},
            ]
        })
    };
    let all = serde_json::json!([rel("v0.9.1", true), rel("v0.9.0", false)]);
    let stable = choose(&all, "x86_64", "0.8.0", false).unwrap();
    assert_eq!(stable.tag, "v0.9.0");
    let pre = choose(&all, "aarch64", "0.9.0", true).unwrap();
    assert_eq!(pre.tag, "v0.9.1");
    assert!(pre.newer && pre.asset.contains("aarch64"));
    assert_eq!(pre.sums_url, "https://example.test/dl/v0.9.1/SHA256SUMS");
    assert!(!choose(&all, "x86_64", "0.9.0", false).unwrap().newer);
    assert_eq!(
        sum_for(
            "AB12  bastion-a.tar.gz\ncd34 *bastion-b.tar.gz\n",
            "bastion-b.tar.gz"
        )
        .as_deref(),
        Some("cd34")
    );
}

#[test]
fn dns_records_validate_and_build_the_right_json() {
    use bastion_core::records::{Rec, parse_rec};
    let rec = |typ: &str, data: &str| Rec {
        typ: typ.into(),
        data: data.into(),
        ..Default::default()
    };
    assert!(rec("A", "1.2.3.4").validate().is_ok());
    assert!(rec("A", "::1").validate().is_err());
    assert!(rec("AAAA", "2001:db8::1").validate().is_ok());
    assert!(rec("TXT", "").validate().is_err());
    assert!(rec("PTR", "x").validate().is_err());
    assert!(
        rec("MX", "mail.example.org").validate().is_err(),
        "MX needs a priority"
    );
    let mut mx = rec("MX", "mail.example.org");
    mx.priority = Some(10);
    assert!(mx.validate().is_ok());
    let mut caa = rec("CAA", "letsencrypt.org");
    caa.tag = "issue".into();
    assert!(caa.validate().is_ok());
    caa.tag = "nope".into();
    assert!(caa.validate().is_err());
    let v = serde_json::json!({"id": 7, "type": "SRV", "name": "_sip._tcp", "data": "sip.example.org", "priority": 1, "weight": 2, "port": 5060, "expandedData": "sip.example.org."});
    let r = parse_rec(&v).unwrap();
    assert_eq!((r.id, r.port, r.weight), (7, Some(5060), Some(2)));
    assert!(r.validate().is_ok());
}

#[test]
fn automatic_web_entry_creates_dns_and_certificate_and_removes_them_again() {
    use bastion_core::auto;
    use bastion_core::dnsprov::{Account, Provider};
    use bastion_core::ports::Kind;
    let mut h = home();
    h.root = h.root.join("auto-test");
    let mut cfg = bastion_core::Config::default();
    cfg.dns_accounts.push(Account {
        name: "duck".into(),
        kind: Provider::from_kind("duckdns", "tok").unwrap(),
    });
    let mut e = ex(
        "blog",
        Kind::Web,
        0,
        "127.0.0.1:2368",
        "blog.me.duckdns.org",
    );
    e.auto = true;
    cfg.ports.push(e);
    let ch = auto::provision(&h, &cfg);
    ch.apply(&mut cfg);
    assert_eq!(cfg.ddns.entries.len(), 1);
    assert_eq!(cfg.ddns.entries[0].host, "me.duckdns.org");
    assert_eq!(cfg.certs.len(), 1);
    assert_eq!(cfg.certs[0].domains, vec!["blog.me.duckdns.org"]);
    assert!(
        cfg.certs[0].validate().is_ok(),
        "no email needed for Let's Encrypt"
    );
    assert!(
        auto::provision(&h, &cfg).is_empty(),
        "nothing new the second time"
    );
    // a hand-made certificate is never removed
    let mut mine = cfg.certs[0].clone();
    mine.name = "mine".into();
    mine.auto = false;
    cfg.certs.push(mine);
    cfg.ports.clear();
    auto::provision(&h, &cfg).apply(&mut cfg);
    assert!(cfg.ddns.entries.is_empty());
    assert_eq!(cfg.certs.len(), 1);
    assert_eq!(cfg.certs[0].name, "mine");
    let _ = std::fs::remove_dir_all(&h.root);
}

#[test]
fn a_name_no_account_controls_says_what_to_do() {
    let e = bastion_core::auto::find_account(&[], "blog.example.org").unwrap_err();
    assert!(e.to_string().contains("press D"));
}

#[test]
fn health_finds_settings_that_cannot_work_and_fixes_them() {
    use bastion_core::{acme::CertEntry, check, ddns::Entry, ports::Expose};
    let h = Home {
        root: std::env::temp_dir().join(format!("bastion-check-{}", std::process::id())),
    };
    let mut cfg = Config::default();
    cfg.l4.front = true;
    cfg.proxy.apps.push(App {
        name: "site".into(),
        server_name: "example.org".into(),
        upstreams: vec![Upstream {
            location: "0.0.0.0:1".into(),
            tls: false,
        }],
        load_balance: LoadBalance::None,
        tls: Tls::Off,
        https_redirection: true,
        group: String::new(),
    });
    cfg.certs.push(CertEntry {
        name: "main".into(),
        domains: vec!["*.example.org".into()],
        ca: "letsencrypt-staging".into(),
        directory: String::new(),
        ca_file: String::new(),
        eab_kid: String::new(),
        eab_hmac_key: String::new(),
        email: String::new(),
        account: "a".into(),
        propagation_secs: 30,
        enabled: true,
        auto: false,
        group: String::new(),
    });
    let wild = Entry {
        name: "w".into(),
        host: "*.example.org".into(),
        account: "a".into(),
        ipv4: true,
        ipv6: Default::default(),
        iface: String::new(),
        enabled: true,
        wildcard: None,
        auto: false,
        group: String::new(),
    };
    assert!(wild.validate().is_err());
    cfg.ddns.entries.push(wild);
    let ssh: Expose =
        toml::from_str("name = 'SSH'\nkind = 'tcp'\npublic_port = 22\ntarget = '0.0.0.0:22'")
            .unwrap();
    cfg.ports.push(ssh);

    let fixes: Vec<check::Fix> = check::warnings(&h, &cfg)
        .into_iter()
        .filter_map(|i| i.fix)
        .collect();
    use check::Fix::*;
    for want in [
        RemovePort { name: "SSH".into() },
        AddDomain {
            cert: "main".into(),
            domain: "example.org".into(),
        },
        RealCa {
            cert: "main".into(),
        },
        FrontOff,
        WildcardHost { entry: "w".into() },
        LocalTargets,
    ] {
        assert!(fixes.contains(&want), "missing {want:?} in {fixes:?}");
        check::apply(&mut cfg, &want).unwrap();
    }
    assert!(cfg.ports.is_empty() && !cfg.l4.front);
    assert_eq!(cfg.certs[0].domains, ["example.org", "*.example.org"]);
    assert_eq!(cfg.certs[0].ca, "letsencrypt");
    assert_eq!(cfg.ddns.entries[0].host, "example.org");
    assert_eq!(cfg.proxy.apps[0].upstreams[0].location, "127.0.0.1:1");
    let left = check::warnings(&h, &cfg);
    assert!(
        left.iter()
            .any(|i| i.text.contains("nothing answers on 127.0.0.1:1")),
        "{left:?}"
    );
    let _ = std::fs::remove_dir_all(&h.root);
}

fn http(port: u16, req: &str) -> String {
    use std::io::{Read, Write};
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(s, "{req}\r\nConnection: close\r\n\r\n").unwrap();
    let mut out = vec![];
    s.read_to_end(&mut out).unwrap();
    String::from_utf8_lossy(&out).into_owned()
}

#[test]
fn hosted_sites_serve_only_what_they_should() {
    use bastion_core::{ports::Kind, sites};
    let h = Home {
        root: std::env::temp_dir().join(format!("bastion-sites-{}", std::process::id())),
    };
    let _ = std::fs::remove_dir_all(&h.root);
    let dir = |n: &str| sites::default_folder(&h, n);
    sites::starter(&dir("hi.example.org"), "Hi <b>", "a & b").unwrap();
    let files = dir("files.example.org");
    std::fs::create_dir_all(files.join("sub dir")).unwrap();
    std::fs::write(files.join("a b#.txt"), "hello file").unwrap();
    std::fs::write(files.join(".hidden"), "SECRET").unwrap();
    for n in [
        "index.html.bak",
        "index.bak.html",
        "a.txt~",
        "Page.OLD",
        "x.html.bak2",
    ] {
        std::fs::write(files.join(n), "SECRET").unwrap();
    }
    std::os::unix::fs::symlink(files.join(".hidden"), files.join("nice.txt")).unwrap();
    std::fs::write(h.root.join("outside.txt"), "SECRET").unwrap();
    std::os::unix::fs::symlink(h.root.join("outside.txt"), files.join("link.txt")).unwrap();

    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut cfg = Config::default();
    cfg.sites.port = port;
    let site = |host: &str, folder: &std::path::Path| {
        ex(host, Kind::Site, 0, folder.to_str().unwrap(), host)
    };
    cfg.ports = vec![
        site("hi.example.org", &dir("hi.example.org")),
        site("files.example.org", &files),
        site("private.example.org", &files),
        site("over.example.org", &files),
        site("off.example.org", &files),
    ];
    cfg.ports[2].site.password = "pw:1".into();
    cfg.ports[3].until = 1;
    cfg.ports[4].enabled = false;
    cfg.save(&h).unwrap();
    let h2 = h.clone();
    std::thread::spawn(move || sites::run(&h2, port));
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(30));
    }
    let get = |host: &str, path: &str, extra: &str| {
        http(port, &format!("GET {path} HTTP/1.1\r\nHost: {host}{extra}"))
    };
    let r = get("HI.example.org:80", "/", "");
    assert!(
        r.starts_with("HTTP/1.1 200") && r.contains("text/html"),
        "{r}"
    );
    assert!(r.contains("Hi &lt;b&gt;") && r.contains("a &amp; b"), "{r}");

    let r = get("files.example.org", "/", "");
    assert!(
        r.contains("./a%20b%23.txt") && r.contains("sub dir/"),
        "{r}"
    );
    assert!(!r.contains("hidden"), "{r}");
    assert!(
        !r.contains("bak") && !r.contains("OLD") && !r.contains('~'),
        "{r}"
    );
    assert_eq!(sites::withheld_copies(&files).len(), 5);
    for fine in [
        "index.html",
        "video.mp4",
        "old.html",
        "backup.zip",
        "notes-old.txt",
        "v1.2.tar.gz",
        ".well-known",
    ] {
        assert!(!sites::withheld(fine), "{fine}");
    }
    let r = get("files.example.org", "/a%20b%23.txt", "");
    assert!(r.contains("text/plain") && r.ends_with("hello file"), "{r}");
    let r = get("files.example.org", "/a%20b%23.txt", "\r\nRange: bytes=6-9");
    assert!(r.starts_with("HTTP/1.1 206") && r.ends_with("file"), "{r}");
    let r = get("files.example.org", "//evil.example/%2e%2e/sub%20dir", "");
    assert!(!r.contains("//evil"), "{r}");
    let r = get("files.example.org", "/sub%20dir", "");
    assert!(r.contains("location: ./sub%20dir/"), "{r}");
    for bad in [
        "/.hidden",
        "/%2ehidden",
        "/nice.txt",
        "/index.html.bak",
        "/index.bak.html",
        "/index.html%2ebak",
        "/INDEX.HTML.BAK",
        "/a.txt~",
        "/Page.OLD",
        "/x.html.bak2",
        "/link.txt",
        "/../outside.txt",
        "/%2e%2e/%2e%2e/outside.txt",
        "/..%2f..%2foutside.txt",
        "/../../bastion.toml",
        "/nope",
    ] {
        let r = get("files.example.org", bad, "");
        assert!(
            r.starts_with("HTTP/1.1 404") && !r.contains("SECRET"),
            "{bad}: {r}"
        );
    }

    // password: never over plain http, then only with the right one
    let tls = "\r\nX-Forwarded-Proto: https";
    assert!(get("private.example.org", "/", "").starts_with("HTTP/1.1 403"));
    assert!(get("private.example.org", "/", tls).starts_with("HTTP/1.1 401"));
    use base64::Engine;
    let auth = |p: &str| {
        let v = base64::engine::general_purpose::STANDARD.encode(format!("me:{p}"));
        format!("{tls}\r\nAuthorization: Basic {v}")
    };
    assert!(get("private.example.org", "/", &auth("no")).starts_with("HTTP/1.1 401"));
    assert!(get("private.example.org", "/", &auth("pw:1")).starts_with("HTTP/1.1 200"));

    assert!(get("over.example.org", "/", "").starts_with("HTTP/1.1 410"));
    assert!(get("off.example.org", "/", "").starts_with("HTTP/1.1 404"));
    assert!(get("other.example.org", "/", "").starts_with("HTTP/1.1 404"));
    assert!(
        http(
            port,
            "POST / HTTP/1.1\r\nHost: hi.example.org\r\nContent-Length: 0"
        )
        .starts_with("HTTP/1.1 405")
    );

    // a change in bastion.toml counts from the next request on
    cfg.ports[4].enabled = true;
    cfg.save(&h).unwrap();
    assert!(get("off.example.org", "/", "").starts_with("HTTP/1.1 200"));

    // the plan sends them to the site server, except those that are over or have no folder
    std::fs::remove_dir_all(dir("hi.example.org")).unwrap();
    let p = bastion_core::ports::plan(&h, &cfg);
    assert!(matches!(&p.verdicts[0], bastion_core::ports::Verdict::Bad(m) if m.contains("folder")));
    assert_eq!(p.verdicts[3], bastion_core::ports::Verdict::Disabled);
    assert_eq!(p.apps[0].upstreams[0].location, format!("127.0.0.1:{port}"));

    // folders with private things in them are refused
    for bad in [
        "/".to_string(),
        std::env::var("HOME").unwrap(),
        h.root.display().to_string(),
        h.root.join("sites").display().to_string(),
        "relative".into(),
        "/does/not/exist".into(),
    ] {
        assert!(sites::check_folder(&h, &bad).is_err(), "{bad}");
    }
    assert!(sites::check_folder(&h, files.to_str().unwrap()).is_ok());
    let _ = std::fs::remove_dir_all(&h.root);
}

#[test]
fn groups_filter_and_follow_what_was_made_automatically() {
    use bastion_core::{
        groups::{self, Class, Filter},
        ports::Kind,
    };
    let mut cfg = Config::default();
    cfg.ports = vec![
        ex("cloud", Kind::Web, 0, "127.0.0.1:1", "cloud.example.org"),
        ex("blog", Kind::Web, 0, "127.0.0.1:2", "blog.example.org"),
        ex("ssh", Kind::Tcp, 2222, "10.0.0.2:22", ""),
    ];
    cfg.ports[0].group = "nextcloud".into();
    cfg.ports[1].group = "sites".into();
    let zone: bastion_core::ddns::Entry =
        toml::from_str("name='z'\nhost='example.org'\naccount='a'\nipv4=true\nauto=true").unwrap();
    cfg.ddns.entries = vec![zone.clone(), zone];
    cfg.ddns.entries[1].auto = false;
    let g = |s: &str| Filter::Group(s.into());

    assert_eq!(groups::names(&cfg), ["nextcloud", "sites"]);
    assert_eq!(groups::shown(&cfg, Class::Port, &g("sites")), [1]);
    assert_eq!(groups::shown(&cfg, Class::Port, &Filter::Ungrouped), [2]);
    // the shared zone belongs to both; the hand-made entry to neither
    assert_eq!(groups::shown(&cfg, Class::Ddns, &g("sites")), [0]);
    assert_eq!(groups::shown(&cfg, Class::Ddns, &g("nextcloud")), [0]);
    assert_eq!(groups::shown(&cfg, Class::Ddns, &Filter::Ungrouped), [1]);
    assert_eq!(groups::tidy(&cfg, " NextCloud "), "nextcloud");

    // survives saving, and old configs without the field still load
    let back: Config = toml::from_str(&toml::to_string(&cfg).unwrap()).unwrap();
    assert_eq!(back.ports[0].group, "nextcloud");
    groups::rename(&mut cfg, "sites", "");
    assert_eq!(groups::names(&cfg), ["nextcloud"]);
    assert_eq!(cfg.ports.len(), 3);
}

#[test]
fn a_certificate_can_be_switched_off_and_kept() {
    use bastion_core::{
        acme::{self, CertEntry, Meta},
        auto, check,
        dnsprov::{Account, Provider},
        ports::{Kind, cert_users, effective_proxy},
    };
    let h = Home {
        root: std::env::temp_dir().join(format!("bastion-certoff-{}", std::process::id())),
    };
    let host = "blog.me.duckdns.org";
    let issue = |c: &CertEntry, ok: bool| {
        std::fs::create_dir_all(c.dir(&h)).unwrap();
        let m = Meta {
            ok,
            not_after: bastion_core::ddns::now() + 80 * 86400,
            ca: c.ca.clone(),
            domains: c.domains.clone(),
            ..Default::default()
        };
        std::fs::write(
            c.dir(&h).join("meta.json"),
            serde_json::to_string(&m).unwrap(),
        )
        .unwrap();
    };
    let mut cfg = Config::default();
    cfg.dns_accounts.push(Account {
        name: "duck".into(),
        kind: Provider::from_kind("duckdns", "tok").unwrap(),
    });
    let mut e = ex("blog", Kind::Web, 0, "127.0.0.1:2368", host);
    e.auto = true;
    e.group = "sites".into();
    cfg.ports.push(e);
    auto::provision(&h, &cfg).apply(&mut cfg);
    cfg.certs[0].ca = "letsencrypt-staging".into();
    let test = cfg.certs[0].name.clone();
    // a failed renewal does not take a certificate away that is still good
    issue(&cfg.certs[0], false);
    assert_eq!(cert_users(&h, &cfg)[&test], [host]);

    // off: the site stops using it and Bastion asks for a new one beside it
    acme::set_enabled(&mut cfg, 0, false);
    assert!(cert_users(&h, &cfg).is_empty());
    auto::provision(&h, &cfg).apply(&mut cfg);
    assert_eq!(cfg.certs.len(), 2);
    assert_eq!(cfg.certs[1].ca, "letsencrypt");
    let real = cfg.certs[1].name.clone();
    assert_ne!(real, test);
    assert!(auto::provision(&h, &cfg).is_empty(), "asked for once");
    issue(&cfg.certs[1], true);
    assert_eq!(cert_users(&h, &cfg)[&real], [host]);

    // both on: the real one wins; real one off: back to the test one
    acme::set_enabled(&mut cfg, 0, true);
    assert_eq!(cert_users(&h, &cfg)[&real], [host]);
    acme::set_enabled(&mut cfg, 1, false);
    assert_eq!(cert_users(&h, &cfg)[&test], [host]);

    // it is the user's now: it stays when the row goes, in the same group
    cfg.ports.clear();
    auto::provision(&h, &cfg).apply(&mut cfg);
    assert_eq!(cfg.certs.len(), 2);
    assert_eq!(cfg.certs[0].group, "sites");

    // a site set up by hand names its certificate; the choice is remembered
    cfg.proxy.apps.push(App {
        name: "site".into(),
        server_name: host.into(),
        upstreams: vec![Upstream {
            location: "127.0.0.1:1".into(),
            tls: false,
        }],
        load_balance: LoadBalance::None,
        tls: Tls::Managed { cert: test.clone() },
        https_redirection: true,
        group: String::new(),
    });
    acme::set_enabled(&mut cfg, 0, false);
    assert_eq!(effective_proxy(&h, &cfg).apps[0].tls, Tls::Off);
    let warned = |cfg: &Config| {
        check::warnings(&h, cfg)
            .iter()
            .any(|i| i.text.contains("switched off"))
    };
    assert!(warned(&cfg));
    acme::set_enabled(&mut cfg, 1, true);
    assert_eq!(cert_users(&h, &cfg)[&real], [host]);
    assert!(!warned(&cfg));
    acme::set_enabled(&mut cfg, 0, true);
    assert_eq!(cert_users(&h, &cfg)[&test], [host]);
    let _ = std::fs::remove_dir_all(&h.root);
}

#[test]
fn a_wildcard_entry_becomes_a_wildcard_record() {
    use bastion_core::{
        ddns::{Entry, plain_with_wildcard},
        dnsprov::Provider,
        records::{Rec, missing_names},
    };
    let dynv6 = Provider::from_kind("dynv6", "t").unwrap();
    let mk = |s: &str| toml::from_str::<Entry>(s).unwrap();
    let mut cfg = Config::default();
    cfg.ddns.entries = vec![
        mk("name='Wildcard'\nhost='*.example.org'\naccount='a'\nipv4=true"),
        mk("name='auto-x'\nhost='example.org'\naccount='a'\nipv4=true\nauto=true"),
    ];
    assert!(cfg.ddns.entries[1].wants_wildcard(&dynv6), "by itself");
    assert_eq!(plain_with_wildcard(&mut cfg, 0), 0);
    assert_eq!(cfg.ddns.entries.len(), 1);
    let e = &cfg.ddns.entries[0];
    assert_eq!((e.name.as_str(), e.wildcard), ("auto-x", Some(true)));
    assert!(e.validate().is_ok());
    let mut off = e.clone();
    off.wildcard = Some(false);
    assert!(!off.wants_wildcard(&dynv6));

    let names = ["*.example.org", "blog.example.org", "other.net"].map(String::from);
    let have = [Rec {
        typ: "AAAA".into(),
        name: "blog".into(),
        ..Default::default()
    }];
    let add = missing_names("example.org", &have, &names);
    assert_eq!(add.len(), 1);
    assert_eq!(
        (&*add[0].typ, &*add[0].name, &*add[0].data),
        ("CNAME", "*", "example.org.")
    );
    assert!(add[0].validate().is_ok());
    assert!(missing_names("example.org", &add, &names[..1]).is_empty());
}

#[test]
fn a_second_certificate_request_takes_what_the_first_one_got() {
    use bastion_core::acme::{CertEntry, Meta, issue_and_record};
    let h = Home {
        root: std::env::temp_dir().join(format!("bastion-acmelock-{}", std::process::id())),
    };
    h.ensure().unwrap();
    let e: CertEntry = toml::from_str(
        "name='main'\ndomains=['example.org']\nca='letsencrypt'\nemail=''\naccount='none'",
    )
    .unwrap();
    // nobody else asking: a real attempt, which fails for want of a DNS account
    let m = issue_and_record(&h, &Config::default(), &e, &mut |_| {});
    assert!(!m.ok && m.message.contains("no DNS account"));
    let lock = std::fs::File::create(h.run_dir().join("acme.lock")).unwrap();
    lock.lock().unwrap();
    let first = std::thread::spawn({
        let (h, e) = (h.clone(), e.clone());
        move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            let m = Meta {
                ok: true,
                issued: bastion_core::ddns::now(),
                not_after: bastion_core::ddns::now() + 1000,
                domains: e.domains.clone(),
                ca: e.ca.clone(),
                ..Default::default()
            };
            let s = serde_json::to_string(&m).unwrap();
            std::fs::write(e.dir(&h).join("meta.json"), s).unwrap();
            drop(lock);
        }
    });
    let m = issue_and_record(&h, &Config::default(), &e, &mut |_| {});
    first.join().unwrap();
    assert!(m.ok, "{}", m.message);
    let _ = std::fs::remove_dir_all(&h.root);
}

#[test]
fn saving_keeps_what_others_changed_in_the_file() {
    let h = Home {
        root: std::env::temp_dir().join(format!("bastion-merge-{}", std::process::id())),
    };
    let _ = std::fs::remove_dir_all(&h.root);
    let row = |n: &str| {
        toml::from_str::<bastion_core::ports::Expose>(&format!(
            "name='{n}'\nkind='tcp'\npublic_port=2222\ntarget='127.0.0.1:1'"
        ))
        .unwrap()
    };
    let mut first = Config::default();
    first.ports = vec![row("a"), row("b"), row("c")];
    first.ddns.entries = vec![
        toml::from_str("name='home'\nhost='example.org'\naccount='d'\nipv4=true\nipv6='address'")
            .unwrap(),
    ];
    first.save(&h).unwrap();

    // a dashboard is open while the command line switches IPv6 off, deletes b and adds x
    let mut open = Config::load(&h).unwrap();
    let mut cli = Config::load(&h).unwrap();
    cli.ddns.entries[0].ipv6 = Default::default();
    cli.ports.remove(1);
    cli.ports.push(row("x"));
    cli.proxy.listen_port = 8080;
    assert!(cli.save(&h).unwrap().is_empty());
    // the dashboard then adds a row, and changes one
    open.ports.push(row("wiki"));
    open.ports[0].public_port = 3333;
    assert!(open.save(&h).unwrap().is_empty());
    let now = Config::load(&h).unwrap();
    assert_eq!(now.ddns.entries[0].ipv6, bastion_core::ddns::V6Mode::Off);
    let names: Vec<&str> = now.ports.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["a", "c", "wiki", "x"]);
    assert_eq!(
        (now.ports[0].public_port, now.proxy.listen_port),
        (3333, 8080)
    );

    // saving again from the same, still outdated memory changes nothing back
    open.ui.theme = "nord".into();
    open.save(&h).unwrap();
    let now = Config::load(&h).unwrap();
    assert_eq!(now.ddns.entries[0].ipv6, bastion_core::ddns::V6Mode::Off);
    assert_eq!((now.ports.len(), now.ui.theme.as_str()), (4, "nord"));

    // the same thing changed on both sides: ours is kept, and it says so
    let mut a = Config::load(&h).unwrap();
    let mut b = Config::load(&h).unwrap();
    b.ports[0].target = "127.0.0.1:5".into();
    b.save(&h).unwrap();
    a.ports[0].target = "127.0.0.1:6".into();
    assert_eq!(a.save(&h).unwrap(), ["ports.a.target"]);
    assert_eq!(Config::load(&h).unwrap().ports[0].target, "127.0.0.1:6");

    // a file with a mistake in it is not overwritten
    std::fs::write(h.config_file(), "[proxy\noops").unwrap();
    assert!(a.save(&h).is_err());
    assert!(
        std::fs::read_to_string(h.config_file())
            .unwrap()
            .contains("oops")
    );
    let _ = std::fs::remove_dir_all(&h.root);
}

#[test]
fn sites_with_https_may_share_a_connection() {
    let app = |n: &str, tls: Tls| App {
        name: n.into(),
        server_name: format!("{n}.example.org"),
        upstreams: vec![Upstream {
            location: "127.0.0.1:1".into(),
            tls: false,
        }],
        load_balance: LoadBalance::None,
        tls,
        https_redirection: true,
        group: String::new(),
    };
    let on = |c: &ProxyConfig| {
        let v: toml::Value = toml::from_str(&c.render(&home())).unwrap();
        v.get("experimental")
            .and_then(|e| e.get("ignore_sni_consistency"))
            .and_then(toml::Value::as_bool)
            == Some(true)
    };
    let mut c = ProxyConfig {
        acme_email: "a@example.org".into(),
        ..Default::default()
    };
    c.apps = vec![app("a", Tls::Acme), app("b", Tls::Off)];
    assert!(!on(&c), "one HTTPS site has nothing to share");
    c.apps.push(app("c", Tls::Acme));
    assert!(on(&c));
    c.shared_connections = false;
    assert!(!on(&c));
}

#[test]
fn an_older_program_cannot_bring_old_settings_back() {
    use bastion_core::{config, ddns::V6Mode};
    let h = Home {
        root: std::env::temp_dir().join(format!("bastion-guard-{}", std::process::id())),
    };
    let _ = std::fs::remove_dir_all(&h.root);
    h.ensure().unwrap();
    // as 0.16 and older wrote it: no format number, and an IPv6 mode Bastion had picked itself
    let old = "[ddns]\ninterval_secs=300\nip_lookup_url='http://127.0.0.1:1'\n\
               [[ddns.entries]]\nname='home'\nhost='example.org'\naccount='d'\nipv4=true\nipv6='address'\n\
               [[ddns.entries]]\nname='six'\nhost='six.example.org'\naccount='d'\nipv4=false\nipv6='address'\n";
    std::fs::write(h.config_file(), old).unwrap();
    Config::upgrade(&h).unwrap();
    let c = Config::load(&h).unwrap();
    assert_eq!(c.version, config::FORMAT);
    assert_eq!(c.ddns.entries[0].ipv6, V6Mode::Auto);
    assert_eq!(c.ddns.entries[1].ipv6, V6Mode::Address, "its only address");
    let mut c = c;
    c.proxy.listen_port = 8080;
    c.save(&h).unwrap();

    // a window from before the update saves its old copy
    std::fs::write(h.config_file(), old).unwrap();
    let now = Config::load(&h).unwrap();
    assert_eq!(now.ddns.entries[0].ipv6, V6Mode::Auto);
    assert_eq!(now.proxy.listen_port, 8080);
    assert!(
        std::fs::read_to_string(h.config_file())
            .unwrap()
            .contains("8080")
    );
    assert_eq!(std::fs::read_to_string(config::set_aside(&h)).unwrap(), old);
    let log = || std::fs::read_to_string(config::log_path(&h)).unwrap();
    assert!(
        log().contains("undone") && log().contains("ddns.entries.home.ipv6: auto -> address"),
        "{}",
        log()
    );

    // an edit by hand is accepted, and noted
    let text = std::fs::read_to_string(h.config_file()).unwrap();
    std::fs::write(h.config_file(), text.replace("\"auto\"", "\"off\"")).unwrap();
    assert_eq!(Config::load(&h).unwrap().ddns.entries[0].ipv6, V6Mode::Off);
    assert!(
        log().contains("ddns.entries.home.ipv6: auto -> off"),
        "{}",
        log()
    );

    // settings of a newer program are left alone
    let text = std::fs::read_to_string(h.config_file()).unwrap();
    std::fs::write(h.config_file(), text.replace("version = 1", "version = 99")).unwrap();
    assert!(now.save(&h).is_err());
    let _ = std::fs::remove_dir_all(&h.root);
}

#[test]
fn ipv6_is_published_only_when_it_can_work() {
    use bastion_core::router::{Hole, State, V6, V6Verdict, judge_v6};
    let mut st = State {
        external: "203.0.113.7".into(),
        ..Default::default()
    };
    let yes = |v4, st: &State| matches!(judge_v6(v4, st, &[80, 443]), V6Verdict::Yes(_));
    assert_eq!(judge_v6(true, &st, &[443]), V6Verdict::Unknown);
    st.v6 = V6::Manual;
    assert!(matches!(judge_v6(true, &st, &[443]), V6Verdict::No(_)));
    assert!(yes(false, &st), "no IPv4 at all");
    st.external = "100.70.0.1".into();
    assert!(yes(true, &st), "CG-NAT");
    st.external = "203.0.113.7".into();
    st.v6 = V6::Pcp;
    let hole = |port| Hole {
        port,
        ..Default::default()
    };
    st.holes = vec![hole(443)];
    assert!(!yes(true, &st), "80 is still closed");
    st.holes.push(hole(80));
    assert!(yes(true, &st));
    st.holes.clear();
    st.v6 = V6::Open;
    assert!(yes(true, &st));
    st.v6 = V6::Manual;
    st.direct = true;
    assert!(yes(true, &st), "no router in front");
}

#[test]
fn sidebar_sizes_are_short_and_never_hide_a_little() {
    let s = bastion_core::sysinfo::short_bytes;
    assert_eq!(s(0), "0M");
    assert_eq!(s(8192), "8K");
    assert_eq!(s(468_107_264), "446M");
    assert_eq!(s(4_111_990_784), "3.8G");
}

#[test]
fn stalwart_names_answers_and_its_row() {
    use bastion_core::stalwart::{StalwartConfig, account_name, refusal, sync_row};
    assert_eq!(account_name(" Anna ").unwrap(), "anna");
    assert_eq!(account_name("anna@example.org").unwrap(), "anna");
    for bad in ["", "an na", ".anna", "a..b", "bastion", "a/b"] {
        assert!(account_name(bad).is_err(), "{bad}");
    }
    let r = |s: &str| refusal(&serde_json::from_str(s).unwrap());
    assert_eq!(r(r#"["x:A/set",{"created":{"a":{"id":"b"}}},"0"]"#), None);
    let weak = r(
        r#"["x:A/set",{"notCreated":{"a":{"type":"invalidProperties","description":"Too weak","properties":["secret"]}}},"0"]"#,
    );
    assert_eq!(weak.as_deref(), Some("Too weak"));
    let other = r(
        r#"["x:A/set",{"notUpdated":{"a":{"type":"x","description":"Bad","properties":["quota"]}}},"0"]"#,
    );
    assert_eq!(other.as_deref(), Some("Bad (quota)"));
    assert_eq!(
        r(r#"["error",{"type":"unknownMethod"},"0"]"#).as_deref(),
        Some("unknownMethod")
    );

    let mut cfg = Config::default();
    cfg.stalwart = StalwartConfig {
        hostname: "cloud.example.org".into(),
        domain: "example.org".into(),
        ..Default::default()
    };
    assert!(cfg.stalwart.validate().is_ok() && !cfg.stalwart.ready());
    sync_row(&mut cfg);
    cfg.stalwart.hostname = "dav.example.org".into();
    sync_row(&mut cfg);
    assert_eq!(cfg.ports.len(), 1, "one row, kept up to date");
    let e = &cfg.ports[0];
    assert_eq!(
        (
            e.name.as_str(),
            e.hostname.as_str(),
            e.target.as_str(),
            e.auto
        ),
        ("cloud", "dav.example.org", "127.0.0.1:8920", true)
    );
    assert_eq!(cfg.stalwart.public_url(&cfg), "https://dav.example.org");
    // without a setup there is nothing to start
    assert!(
        bastion_core::service::Service::Stalwart
            .nothing_to_serve(&home(), &cfg)
            .is_some()
    );
}

#[test]
fn mail_records_are_picked_and_never_contradict_the_zone() {
    use bastion_core::{
        mailout::{Step, step, wanted_records},
        records::Rec,
    };
    let zone = "k1._domainkey.example.org. IN TXT \"v=DKIM1; k=ed25519; p=aa(b\"\n\
        k2._domainkey.example.org. IN TXT (\n    \"v=DKIM1; k=rsa; p=AAA\"\n    \"BBB\"\n)\n\
        cloud.example.org. IN TXT \"v=spf1 a -all\"\n\
        example.org. IN TXT \"v=spf1 mx -all\"\n\
        example.org. IN MX 10 example.org.\n\
        _dmarc.example.org. IN TXT \"v=DMARC1; p=reject; rua=mailto:postmaster@example.org\"\n\
        _imaps._tcp.example.org. IN SRV 0 1 993 cloud.example.org.\n\
        _pop3s._tcp.example.org. IN SRV 0 1 995 cloud.example.org.\n\
        mta-sts.example.org. IN CNAME cloud.example.org.\n\
        _mta-sts.example.org. IN TXT \"v=STSv1; id=1\"\n\
        example.org. IN CAA 0 issue \"letsencrypt.org\"\n\
        other.net. IN MX 10 other.net.\n";
    let w = wanted_records(zone, "example.org", "cloud.example.org");
    let short: Vec<(&str, &str, &str)> = w
        .iter()
        .map(|r| (r.typ.as_str(), r.name.as_str(), r.data.as_str()))
        .collect();
    assert_eq!(
        short,
        [
            ("TXT", "k1._domainkey", "v=DKIM1; k=ed25519; p=aa(b"),
            ("TXT", "k2._domainkey", "v=DKIM1; k=rsa; p=AAABBB"),
            ("TXT", "", "v=spf1 mx -all"),
            ("MX", "", "example.org."),
            ("TXT", "_dmarc", "v=DMARC1; p=reject"),
            ("SRV", "_imaps._tcp", "cloud.example.org."),
        ]
    );
    assert_eq!((w[3].priority, w[5].port), (Some(10), Some(993)));
    assert!(w.iter().all(|r| r.validate().is_ok()));

    let have = |typ: &str, name: &str, data: &str| Rec {
        typ: typ.into(),
        name: name.into(),
        data: data.into(),
        ..Default::default()
    };
    let (spf, mx, dmarc) = (&w[2], &w[3], &w[4]);
    assert_eq!(step(spf, &[have("TXT", "", "site-check=1")]), Step::Add);
    assert_eq!(
        step(spf, &[have("TXT", "", "\"v=spf1 mx -all\"")]),
        Step::There
    );
    assert!(matches!(
        step(spf, &[have("TXT", "", "v=spf1 include:x -all")]),
        Step::Conflict(_)
    ));
    assert_eq!(step(mx, &[have("MX", "", "example.org")]), Step::There);
    assert!(matches!(
        step(mx, &[have("MX", "", "mx.other.net.")]),
        Step::Conflict(_)
    ));
    assert_eq!(
        step(dmarc, &[have("TXT", "_dmarc", "v=DMARC1; p=none")]),
        Step::There
    );
}

#[test]
fn a_waiting_message_says_why() {
    let why = |s: &str| bastion_core::mailout::why(&serde_json::from_str(s).unwrap());
    assert_eq!(
        why(
            r#"{"@type":"TemporaryFailure","errorType":"unexpectedResponse","responseHostname":"mx.example.net","responseCode":421,"responseMessage":"try\nlater"}"#
        ),
        "mx.example.net said: 421 try later"
    );
    assert_eq!(
        why(
            r#"{"@type":"TemporaryFailure","errorType":"connectionError","errorMessage":"timed out"}"#
        ),
        "timed out"
    );
    assert_eq!(why(r#"{"@type":"Scheduled"}"#), "waiting for its next try");
}

#[test]
fn backups_are_due_kept_and_found() {
    use bastion_core::backup::{self, BackupConfig, Manifest, State};
    let mut cfg = Config::default();
    let st = |ok_at, tried| State {
        ok_at,
        tried,
        ..Default::default()
    };
    let (day, now) = (86400, 1_000_000_000);
    let due = |cfg: &Config, s: &State, hour| backup::due(cfg, s, now, hour);
    assert!(!due(&cfg, &st(0, 0), 3), "not switched on");
    cfg.backup.auto = Some(true);
    assert!(due(&cfg, &st(0, 0), 12), "the first one at once");
    assert!(due(&cfg, &st(now - day, now - day), 3));
    assert!(!due(&cfg, &st(now - day, now - day), 4), "the wrong hour");
    assert!(
        due(&cfg, &st(now - 2 * day, now - 2 * day), 4),
        "it was off at night"
    );
    assert!(!due(&cfg, &st(now - 3600, now - 3600), 3));
    assert!(
        !due(&cfg, &st(now - 2 * day, now - 60), 3),
        "failed a minute ago"
    );

    let bad = |f: fn(&mut BackupConfig)| {
        let mut b = BackupConfig::default();
        f(&mut b);
        b.validate().is_err()
    };
    assert!(bad(|b| b.keep = 0) && bad(|b| b.hour = 24) && bad(|b| b.folder = "x".into()));
    assert!(bad(|b| b.copy_to = "/no/such/drive".into()));

    // a real one, of the settings only, with nothing running
    let h = Home {
        root: std::env::temp_dir().join(format!("bastion-backup-{}", std::process::id())),
    };
    let _ = std::fs::remove_dir_all(&h.root);
    // nothing for a background process to do
    cfg.backup.auto = None;
    cfg.backup.keep = 2;
    cfg.proxy.listen_port = 8081;
    cfg.save(&h).unwrap();
    let dir = cfg.backup.folder(&h);
    // an unfinished one and something else must never count, nor be removed as an old backup
    for n in ["bastion-19990101-000000", "photos"] {
        std::fs::create_dir_all(dir.join(n)).unwrap();
    }
    for t in [5, 6] {
        let d = dir.join(format!("bastion-old-{t}"));
        std::fs::create_dir_all(&d).unwrap();
        let m = Manifest {
            time: t,
            version: String::new(),
            parts: vec![],
            bytes: 0,
            missed: vec![],
        };
        std::fs::write(d.join("backup.json"), serde_json::to_string(&m).unwrap()).unwrap();
    }
    backup::run(&h, &cfg).unwrap();
    let v = backup::list(&dir);
    assert_eq!(v.len(), 2);
    assert_eq!(v[1].name, "bastion-old-6");
    assert!(dir.join("photos").exists() && dir.join("bastion-19990101-000000").exists());

    cfg.proxy.listen_port = 9999;
    cfg.save(&h).unwrap();
    backup::restore(&h, &v[0], &[backup::Part::Settings]).unwrap();
    assert_eq!(Config::load(&h).unwrap().proxy.listen_port, 8081);
    assert!(backup::restore(&h, &v[0], &[backup::Part::Git]).is_err());
    let _ = std::fs::remove_dir_all(&h.root);
}

#[test]
fn domain_proofs_are_read_as_sites_show_them() {
    use bastion_core::{
        proof::{host, outdated, value},
        records::Rec,
    };
    let h = |t: &str| host(t, "example.org").unwrap();
    assert_eq!(h("_fluxer.example.org"), "_fluxer.example.org");
    assert_eq!(h(" _Discord.example.org. "), "_discord.example.org");
    assert_eq!(h("_discord"), "_discord.example.org");
    assert_eq!(h("@"), "example.org");
    assert_eq!(h("https://example.org/x"), "example.org");
    assert!(host("_x", "").is_err() && host("a b.org", "").is_err());
    assert_eq!(value(" \"dh=abc\" ").unwrap(), "dh=abc");
    assert!(value("").is_err() && value("a\nb").is_err());

    let rec = |typ: &str, name: &str, data: &str| Rec {
        typ: typ.into(),
        name: name.into(),
        data: data.into(),
        ..Default::default()
    };
    let have = [
        rec("TXT", "_fluxer", "fluxer-verification=old"),
        rec("TXT", "_fluxer", "fluxer-verification=new"),
        rec("TXT", "_fluxer", "other=1"),
        rec("TXT", "", "google-site-verification=a"),
    ];
    let old = outdated(&have, "_fluxer", "fluxer-verification=new");
    assert_eq!(old.len(), 1);
    assert_eq!(old[0].data, "fluxer-verification=old");
    assert!(outdated(&have, "", "google-site-verification=b").is_empty());
}

#[test]
fn file_lists_and_names_are_safe() {
    use bastion_core::files::{Tally, check_name, free_name, local_path, parse_list};
    let r = |href: &str, dir: bool, size: u64| {
        format!(
            "<D:response><D:href>{href}</D:href><D:propstat><D:prop><D:resourcetype>{}</D:resourcetype><D:getcontentlength>{size}</D:getcontentlength></D:prop></D:propstat></D:response>",
            if dir { "<D:collection/>" } else { "" }
        )
    };
    let xml = format!(
        "<D:multistatus>{}{}{}{}{}{}{}</D:multistatus>",
        // the folder itself, written differently from how it was asked for
        r("/dav/file/anna@example.org/My%20docs/", true, 0),
        r(
            "/dav/file/anna%40example.org/My%20docs/b%C3%BCrig.txt",
            false,
            5
        ),
        r("/dav/file/anna%40example.org/My%20docs/Zoo/", true, 0),
        r("/dav/file/anna%40example.org/My%20docs/a&amp;b", false, 1),
        r(
            "/dav/file/anna%40example.org/My%20docs/..%2F..%2Fetc%2Fpasswd",
            false,
            1
        ),
        r("/dav/file/anna%40example.org/My%20docs/%2E%2E", true, 1),
        r("/dav/file/anna%40example.org/My%20docs/x%1B%5B2J", false, 1),
    );
    let v = parse_list(&xml, "/dav/file/anna%40example.org/My%20docs/");
    let names: Vec<(&str, bool, u64)> =
        v.iter().map(|i| (i.name.as_str(), i.dir, i.size)).collect();
    assert_eq!(
        names,
        [("Zoo", true, 0), ("a&b", false, 1), ("bürig.txt", false, 5)]
    );
    for bad in ["", ".", "..", "a/b", "a\nb"] {
        assert!(check_name(bad).is_err(), "{bad:?}");
    }
    assert_eq!(free_name("a.txt", |_| false), "a.txt");
    assert_eq!(free_name("a.txt", |n| n != "a (3).txt"), "a (3).txt");
    assert_eq!(free_name(".env", |n| n == ".env"), ".env (2)");
    assert!(local_path("photos").is_err() && local_path("/x").is_ok());
    let t = Tally {
        files: 1,
        bytes: 10,
        failed: vec!["b: no".into(), "c: no".into()],
    };
    assert!(
        t.say("copied")
            .unwrap_err()
            .to_string()
            .contains("not b: no, and 1 more")
    );

    use bastion_core::stalwart::file_limit;
    assert_eq!(file_limit(892 << 20) >> 20, 74);
    assert_eq!(file_limit(100 << 20) >> 20, 25);
    assert_eq!(file_limit(64 << 30) >> 20, 1024);
}

#[test]
fn apps_in_containers_are_checked_and_described() {
    use bastion_core::{
        apps::{App, READY, parse_port, sync_rows, words},
        engine::{split_image, unframe},
    };
    assert_eq!(split_image("a/b"), ("a/b".into(), "latest".into()));
    assert_eq!(
        split_image("localhost:5000/a"),
        ("localhost:5000/a".into(), "latest".into())
    );
    assert_eq!(
        split_image("ghcr.io/a/b:1.2"),
        ("ghcr.io/a/b".into(), "1.2".into())
    );
    assert_eq!(
        unframe(b"\x01\0\0\0\0\0\0\x03hi\n\x02\0\0\0\0\0\0\x02e\n"),
        "hi\ne\n"
    );
    assert_eq!(unframe(b"plain"), "plain");
    assert_eq!(
        words(r#"A=1 "B=x y" C='q "z"' "#),
        ["A=1", "B=x y", r#"C=q "z""#]
    );
    assert_eq!(parse_port("53:54/udp").unwrap(), (53, 54, true));
    assert_eq!(parse_port("80").unwrap(), (80, 80, false));
    for bad in ["", "0", "a:b", "1:2/sctp", "70000"] {
        assert!(parse_port(bad).is_err(), "{bad}");
    }
    let base = App {
        name: "notes".into(),
        image: "a/b:1".into(),
        hostname: "notes.example.org".into(),
        port: 80,
        host_port: 8930,
        publish: vec!["2222:22".into()],
        folders: vec!["/data".into(), "/srv:/music".into()],
        enabled: true,
        ..Default::default()
    };
    base.validate().unwrap();
    let bad = |f: &dyn Fn(&mut App)| {
        let mut a = base.clone();
        f(&mut a);
        a.validate().is_err()
    };
    assert!(bad(&|a| a.name = "No Way".into()));
    assert!(bad(&|a| a.image = "a b".into()));
    assert!(bad(&|a| a.image = "../../info".into()));
    assert!(bad(&|a| a.port = 0));
    assert!(bad(&|a| a.env = vec!["x".into()]));
    assert!(bad(&|a| a.publish = vec!["1:1".into(), "1:2".into()]));
    // handing over the machine
    for f in [
        "/:/host",
        "/etc:/x",
        "/var/run/docker.sock:/s",
        "/proc:/p",
        "data",
        "/",
    ] {
        assert!(bad(&|a| a.folders = vec![f.into()]), "{f}");
    }
    let s = base.spec();
    // the web port is for the proxy only
    assert_eq!(s.ports[0], ("127.0.0.1".into(), 8930, 80, false));
    assert_eq!(s.ports[1], (String::new(), 2222, 22, false));
    assert_eq!(s.mounts[0], ("bastion-notes-data".into(), "/data".into()));
    assert_eq!(s.mounts[1], ("/srv".into(), "/music".into()));
    let mut later = base.clone();
    later.generation = 2;
    assert_eq!(later.spec().mounts[0].0, "bastion-notes-data-g2");
    assert_ne!(later.spec().labels, s.labels, "a change is noticed");

    let mut cfg = Config::default();
    cfg.containers.apps = vec![base];
    sync_rows(&mut cfg);
    sync_rows(&mut cfg);
    assert_eq!(cfg.ports.len(), 1);
    assert_eq!(
        (cfg.ports[0].name.as_str(), cfg.ports[0].target.as_str()),
        ("app-notes", "127.0.0.1:8930")
    );
    cfg.containers.apps[0].hostname.clear();
    sync_rows(&mut cfg);
    assert!(cfg.ports.is_empty());
    cfg.containers.apps[0].generation = 3;
    bastion_core::apps::forget(&mut cfg, "notes", false);
    assert!(cfg.containers.apps.is_empty());
    assert_eq!(cfg.containers.kept["notes"], 3);
    bastion_core::apps::forget(&mut cfg, "notes", true);
    assert!(cfg.containers.kept.is_empty());

    for r in &READY {
        let a = r.app(r.name, "x.example.org", "https://x.example.org");
        a.validate().unwrap();
        assert!(!a.env.iter().any(|e| e.contains('{')), "{}", r.name);
    }
}
