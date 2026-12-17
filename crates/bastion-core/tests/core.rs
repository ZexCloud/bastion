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
    });
    c.routes.push(Route {
        name: "web".into(),
        protocol: Proto::Tls,
        targets: vec!["127.0.0.1:443".into()],
        load_balance: L4Balance::SourceIp,
        server_names: vec!["a.example".into()],
        alpn: vec!["h2".into()],
    });
    let v: toml::Value = toml::from_str(&c.render()).unwrap();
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
    assert!(z.serial >= 2026_01_01_00, "serial {}", z.serial);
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
