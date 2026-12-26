//! The DNS server for the devices at home: most names go to one provider, e.g. one that blocks ads,
//! and the domain endings only OpenNIC knows go to OpenNIC's servers. All of it encrypted, as many
//! routers answer plain DNS themselves, whoever it was meant for.
//!
//! hickory-dns does the work; here are its settings, the list of endings, and a look at whether it
//! does what it should.

use crate::{
    config::Config,
    dns::{PRESETS, Preset},
    netinfo,
    paths::Home,
    proxy::q,
    remote::at_home,
    service::{Service, Status},
};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    fmt::Write as _,
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
    time::{Duration, Instant},
};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct HomeDns {
    pub on: bool,
    /// one of [`PRESETS`]
    pub provider: String,
    pub opennic: bool,
    /// the endings OpenNIC listed last; empty = [`ENDINGS`]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub endings: Vec<String>,
    /// names that a server of the user's own knows
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<Rule>,
}

impl Default for HomeDns {
    fn default() -> Self {
        Self {
            on: false,
            provider: "AdGuard".into(),
            opennic: true,
            endings: vec![],
            rules: vec![],
        }
    }
}

/// `lan` and everything below it goes to this server.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    pub zone: String,
    pub server: IpAddr,
}

/// What OpenNIC had on 2026-12-26. `fur` belongs to a friendly project and is not in their own list.
pub const ENDINGS: [&str; 18] = [
    "bbs",
    "chan",
    "cyb",
    "dyn",
    "epic",
    "geek",
    "gopher",
    "indy",
    "libre",
    "neo",
    "null",
    "o",
    "opennic.glue",
    "oss",
    "oz",
    "parody",
    "pirate",
    "fur",
];

/// OpenNIC's servers are run by volunteers. These speak DNS over TLS with a valid certificate;
/// hickory prefers the ones that answer fastest and passes over those that do not.
const OPENNIC: [(&str, &str); 8] = [
    ("15.204.135.28", "dns.sorcerousmachine.com"),
    ("148.113.235.58", "atc-dns-na-east-01.sjmnic.org"),
    ("46.102.156.180", "korridor.semia-infra.net"),
    ("95.216.99.249", "dns.froth.zone"),
    ("94.247.43.254", "opennic1.eth-services.de"),
    ("195.10.195.195", "opennic2.eth-services.de"),
    ("80.152.203.134", "kekew.info"),
    ("103.1.184.110", "dns1.slowb.ro"),
];

impl HomeDns {
    pub fn preset(&self) -> &'static Preset {
        PRESETS
            .iter()
            .find(|p| p.name == self.provider)
            .unwrap_or(&PRESETS[0])
    }

    pub fn endings(&self) -> Vec<String> {
        match (self.opennic, self.endings.is_empty()) {
            (false, _) => vec![],
            (_, true) => ENDINGS.map(String::from).to_vec(),
            _ => self.endings.clone(),
        }
    }

    /// `lan=192.168.1.1, corp.example=10.0.0.1`
    pub fn parse_rules(s: &str) -> Result<Vec<Rule>> {
        s.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| {
                let (z, a) = s
                    .split_once('=')
                    .with_context(|| format!("'{s}' should look like lan=192.168.1.1"))?;
                let zone = z
                    .trim()
                    .trim_start_matches("*.")
                    .trim_matches('.')
                    .to_lowercase();
                if !name_ok(&zone) {
                    bail!("'{}' is not a domain", z.trim());
                }
                let server: IpAddr = a
                    .trim()
                    .parse()
                    .with_context(|| format!("'{}' is not an IP address", a.trim()))?;
                Ok(Rule { zone, server })
            })
            .collect()
    }

    pub fn rules_text(&self) -> String {
        self.rules
            .iter()
            .map(|r| format!("{}={}", r.zone, r.server))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// The forwarding part of hickory's settings. `own` are zones served here: they come first.
    pub fn render(&self, own: &[String], nets: &[String]) -> String {
        let mut o = String::new();
        let mut had: Vec<String> = own.to_vec();
        let mut zone = |name: &str, servers: &[(String, String)]| {
            if had.iter().any(|h| h == name) {
                return;
            }
            had.push(name.into());
            let _ = write!(
                o,
                "\n[[zones]]\nzone = {}\nzone_type = \"External\"\n[[zones.stores]]\ntype = \"forward\"\n",
                q(name)
            );
            for (ip, tls) in servers {
                let how = if tls.is_empty() {
                    "{ protocol = { type = \"udp\" } }, { protocol = { type = \"tcp\" } }".into()
                } else {
                    format!(
                        "{{ protocol = {{ type = \"tls\", server_name = {} }} }}",
                        q(tls)
                    )
                };
                let _ = write!(
                    o,
                    "[[zones.stores.name_servers]]\nip = {}\nconnections = [{how}]\n",
                    q(ip)
                );
            }
        };
        // the user's own rules win over everything but the zones served here
        for r in &self.rules {
            zone(&r.zone, &[(r.server.to_string(), String::new())]);
        }
        let on = OPENNIC.map(|(i, n)| (i.to_string(), n.to_string()));
        for e in self.endings() {
            zone(&e, &on);
        }
        let p = self.preset();
        let main: Vec<(String, String)> = p
            .servers
            .iter()
            // without IPv6 those would only cost time
            .filter(|s| !s.contains(':'))
            .map(|s| (s.to_string(), p.dot_host.to_string()))
            .collect();
        zone(".", &main);
        let l: Vec<String> = nets.iter().map(|n| q(n)).collect();
        format!("allow_networks = [{}]\n{o}", l.join(", "))
    }
}

fn name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() < 200
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() < 64
                && !l.starts_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// Who may ask: this machine, the home network and VPNs. An open one would be abused for attacks
/// on others.
pub fn networks() -> Vec<String> {
    let mut v: Vec<String> = [
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "100.64.0.0/10",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    ]
    .map(String::from)
    .into();
    // devices at home use their public IPv6 addresses among each other
    if let Some((ip, _, _)) = netinfo::global_ipv6(None) {
        v.push(netinfo::network_of(ip, 64));
    }
    v
}

/// Where to listen. When something else has the port on one address (systemd-resolved has it on
/// 127.0.0.53), everything at once does not work, and the addresses have to be named.
pub fn listen(port: u16) -> (Vec<String>, Vec<String>) {
    let others: Vec<IpAddr> = netinfo::listeners()
        .into_iter()
        .filter(|l| l.port == port && !l.process.contains("hickory"))
        .map(|l| l.addr)
        .collect();
    if others.is_empty() || others.iter().any(IpAddr::is_unspecified) {
        return (vec!["0.0.0.0".into()], vec!["::".into()]);
    }
    let (mut v4, mut v6) = (vec![], vec![]);
    for a in netinfo::interfaces().into_iter().flat_map(|i| i.addrs) {
        let Ok(ip) = a.split('/').next().unwrap_or("").parse::<IpAddr>() else {
            continue;
        };
        if others.contains(&ip) {
            continue;
        }
        match ip {
            IpAddr::V4(i) => v4.push(i.to_string()),
            // link-local ones need to say on which interface
            IpAddr::V6(i) if !i.is_unicast_link_local() => v6.push(i.to_string()),
            _ => {}
        }
    }
    (v4, v6)
}

/// The address devices at home should use.
pub fn address() -> Option<Ipv4Addr> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?;
    match s.local_addr().ok()?.ip() {
        IpAddr::V4(a) if !a.is_unspecified() => Some(a),
        _ => None,
    }
}

// ---------------------------------------------------------------- asking

const A: u16 = 1;
const TXT: u16 = 16;

/// The question as it goes over the wire.
fn question(id: u16, name: &str, kind: u16) -> Vec<u8> {
    let mut b = id.to_be_bytes().to_vec();
    // please look it up; one question
    b.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for l in name.split('.').filter(|l| !l.is_empty()) {
        b.push(l.len() as u8);
        b.extend(l.as_bytes());
    }
    b.push(0);
    b.extend(kind.to_be_bytes());
    b.extend([0, 1]);
    b
}

/// Skip a name, which may end in a pointer to another one.
fn after_name(b: &[u8], mut at: usize) -> Option<usize> {
    loop {
        match *b.get(at)? {
            0 => return Some(at + 1),
            n if n & 0xc0 == 0xc0 => return Some(at + 2),
            n => at += 1 + n as usize,
        }
    }
}

/// Response code, and the data of all answers of this kind.
fn answers(b: &[u8], id: u16, kind: u16) -> Option<(u8, Vec<Vec<u8>>)> {
    let n = |i: usize| Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]));
    if n(0)? != id || b.get(2)? & 0x80 == 0 {
        return None;
    }
    let mut at = 12;
    for _ in 0..n(4)? {
        at = after_name(b, at)? + 4;
    }
    let mut v = vec![];
    for _ in 0..n(6)? {
        at = after_name(b, at)?;
        let (k, len) = (n(at)?, n(at + 8)? as usize);
        let d = b.get(at + 10..at + 10 + len)?;
        if k == kind {
            v.push(d.to_vec());
        }
        at += 10 + len;
    }
    Some((b[3] & 15, v))
}

fn ask(at: SocketAddr, name: &str, kind: u16, wait: Duration) -> Result<(u8, Vec<Vec<u8>>)> {
    let s = UdpSocket::bind(if at.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" })?;
    // only answers from there count
    s.connect(at)?;
    s.set_read_timeout(Some(wait))?;
    let mut r = [0u8; 2];
    std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom")?, &mut r)?;
    let id = u16::from_be_bytes(r);
    s.send(&question(id, name, kind))?;
    let (mut b, end) = ([0u8; 4096], Instant::now() + wait);
    while Instant::now() < end {
        let n = s.recv(&mut b).context("no answer")?;
        if let Some(a) = answers(&b[..n], id, kind) {
            return Ok(a);
        }
    }
    bail!("no answer")
}

fn addresses(at: SocketAddr, name: &str) -> Result<Vec<Ipv4Addr>> {
    let (_, v) = ask(at, name, A, Duration::from_secs(6))?;
    Ok(v.iter()
        .filter_map(|d| <[u8; 4]>::try_from(d.as_slice()).ok())
        .map(Ipv4Addr::from)
        .collect())
}

/// Does something on the way answer plain DNS that was meant for others? Nobody has this address, so
/// whoever answers is in between.
pub fn intercepted() -> bool {
    let nobody = SocketAddr::from(([192, 0, 2, 53], 53));
    ask(nobody, "example.org", A, Duration::from_millis(1500)).is_ok()
}

// ---------------------------------------------------------------- setting it up

pub fn here(cfg: &Config) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], cfg.nameserver.listen_port))
}

/// Does the installed hickory-dns speak encrypted DNS? One built with its usual options does not.
fn capable(h: &Home) -> bool {
    Service::Hickory.binary(h).is_some()
        && Service::Hickory
            .installed_from(h)
            .is_some_and(|v| v.contains(crate::install::DNS_MARK))
}

/// One thing that was tried: what, whether it is fine, what came out.
pub type Finding = (String, bool, String);

/// Ask it the kinds of names it is there for.
pub fn check(cfg: &Config) -> Vec<Finding> {
    let (at, d) = (here(cfg), &cfg.nameserver.home);
    let mut asked: Vec<(String, &str, bool)> =
        vec![("ordinary names".into(), "example.org", false)];
    let p = d.preset();
    if p.note.contains("ads") {
        asked.push(("ads are blocked".into(), "doubleclick.net", true));
    }
    if d.opennic {
        asked.push(("OpenNIC names".into(), "be.libre", false));
    }
    let t: Vec<_> = asked
        .into_iter()
        .map(|(what, name, none)| {
            let r = std::thread::spawn(move || addresses(at, name));
            (what, name, none, r)
        })
        .collect();
    t.into_iter()
        .map(|(what, name, none, r)| {
            let r = r.join().unwrap_or_else(|_| bail!("no answer"));
            match r {
                Err(e) => (what, false, format!("{name}: {e:#}")),
                Ok(v) => {
                    let real = v.iter().any(|a| !a.is_unspecified());
                    let l: Vec<String> = v.iter().map(ToString::to_string).collect();
                    let said = if real {
                        l.join(" ")
                    } else {
                        "no address".into()
                    };
                    (what, real != none, format!("{name} → {said}"))
                }
            }
        })
        .collect()
}

/// Make it so: install or renew the program, restart it, try it. Returns what to tell the user.
pub fn apply(h: &Home, cfg: &Config) -> Result<String> {
    let d = &cfg.nameserver.home;
    let s = Service::Hickory;
    if !d.on {
        if cfg.nameserver.zones.is_empty() {
            s.stop(h)?;
        } else {
            s.reload(h, cfg)?;
        }
        return Ok("the DNS server for your home is off".into());
    }
    if !capable(h) {
        s.install(h, crate::install::Source::Release)?;
    }
    s.stop(h)?;
    s.start(h, cfg).map_err(|e| {
        if cfg.nameserver.listen_port < 1024
            && crate::ports::port_denied(cfg.nameserver.listen_port)
        {
            anyhow::anyhow!(
                "port {} needs a permission: press F on the Ports tab, then s here",
                cfg.nameserver.listen_port
            )
        } else {
            e
        }
    })?;
    crate::daemon::start(h)?;
    // it connects to the servers when the first question comes
    let mut bad: Vec<Finding> = vec![];
    for _ in 0..3 {
        bad = check(cfg).into_iter().filter(|f| !f.1).collect();
        if bad.is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    if let Some((what, _, said)) = bad.first() {
        bail!("it runs, but this does not work: {what} ({said})");
    }
    Ok(format!(
        "it works. Set {} as the DNS server on your router or on a device",
        address().map_or("this server's address".into(), |a| a.to_string())
    ))
}

// ---------------------------------------------------------------- keeping up

/// The endings among what OpenNIC lists that do not exist on the ordinary internet, too: nobody
/// should be able to take over `.org` that way.
fn wanted(listed: &[String], official: &[String]) -> Option<Vec<String>> {
    let mut v: Vec<String> = listed
        .iter()
        .map(|s| s.trim_matches('.').to_lowercase())
        .filter(|s| name_ok(s) && (!s.contains('.') || s == "opennic.glue"))
        .filter(|s| !official.contains(s))
        .collect();
    // something is wrong with a list this short, on either side
    if v.len() < 5 || v.len() > 200 || official.len() < 1000 {
        return None;
    }
    v.push("fur".into());
    v.sort();
    v.dedup();
    Some(v)
}

fn listed(cfg: &Config) -> Result<Vec<String>> {
    let (_, v) = ask(here(cfg), "tlds.opennic.glue", TXT, Duration::from_secs(6))?;
    let mut out = vec![];
    for d in v {
        let mut at = 0;
        while let Some(n) = d.get(at) {
            let end = at + 1 + *n as usize;
            out.push(String::from_utf8_lossy(d.get(at + 1..end).unwrap_or(&[])).into_owned());
            at = end;
        }
    }
    Ok(out)
}

/// Once a day: are there new endings?
pub fn tick(h: &Home, cfg: &Config) -> Result<Option<String>> {
    let d = &cfg.nameserver.home;
    let note = h.run_dir().join("opennic-checked");
    let fresh = std::fs::metadata(&note)
        .and_then(|m| m.modified())
        .is_ok_and(|t| t.elapsed().is_ok_and(|a| a.as_secs() < 86400));
    if !d.on || !d.opennic || fresh || !matches!(Service::Hickory.status(h), Status::Running(_)) {
        return Ok(None);
    }
    std::fs::write(&note, "")?;
    let l = listed(cfg)?;
    let r = crate::http::get(
        "https://data.iana.org/TLD/tlds-alpha-by-domain.txt",
        &[],
        &[],
    )?;
    if !r.ok() {
        bail!("the list of official endings: HTTP {}", r.status);
    }
    let official: Vec<String> = r
        .body
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| l.trim().to_lowercase())
        .collect();
    let Some(new) = wanted(&l, &official) else {
        return Ok(None);
    };
    let mut old = d.endings();
    old.sort();
    if new == old {
        return Ok(None);
    }
    // read again: asking took a while
    let mut cfg = Config::load(h)?;
    cfg.nameserver.home.endings = new.clone();
    cfg.save(h)?;
    Service::Hickory.reload(h, &cfg)?;
    Ok(Some(format!("OpenNIC has {} endings now", new.len())))
}

pub fn problems(h: &Home, cfg: &Config) -> Vec<String> {
    let d = &cfg.nameserver.home;
    if !d.on {
        return vec![];
    }
    let mut v = vec![];
    if !matches!(Service::Hickory.status(h), Status::Running(_)) {
        v.push(
            "the DNS server for your home is not running: devices that use it find nothing (DNS server tab, s)"
                .into(),
        );
    } else if ask(here(cfg), "example.org", A, Duration::from_secs(4)).is_err() {
        v.push(format!(
            "the DNS server for your home gets no answers from {}",
            d.preset().name
        ));
    }
    v
}

/// Rules that send names to a server on the internet do so unencrypted.
pub fn open_rules(d: &HomeDns) -> Vec<&Rule> {
    d.rules
        .iter()
        .filter(|r| !at_home(&r.server.to_string()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_go_where_they_belong() {
        let d = HomeDns {
            on: true,
            rules: HomeDns::parse_rules("lan=192.168.1.1, *.Corp.example.=10.0.0.1,").unwrap(),
            ..Default::default()
        };
        let t = d.render(&["libre".into()], &["127.0.0.0/8".into()]);
        let v: toml::Value = toml::from_str(&t).unwrap();
        let z = v["zones"].as_array().unwrap();
        let find = |n: &str| z.iter().find(|z| z["zone"].as_str() == Some(n));
        let servers = |n: &str| {
            find(n).unwrap()["stores"][0]["name_servers"]
                .as_array()
                .unwrap()
                .clone()
        };
        assert_eq!(servers("lan")[0]["ip"].as_str(), Some("192.168.1.1"));
        assert!(find("corp.example").is_some());
        assert_eq!(servers("geek").len(), OPENNIC.len());
        let main = servers(".");
        assert_eq!(main[0]["ip"].as_str(), Some("94.140.14.14"));
        assert_eq!(
            main[0]["connections"][0]["protocol"]["server_name"].as_str(),
            Some("dns.adguard-dns.com")
        );
        // served here, so nobody else is asked
        assert!(find("libre").is_none());
        // nothing but home rules may leave unencrypted
        for z in z {
            let name = z["zone"].as_str().unwrap();
            if name != "lan" && name != "corp.example" {
                assert!(!z.to_string().contains("\"udp\""), "{name}");
            }
        }
        for bad in ["lan", "lan=x", "=1.1.1.1", "a b=1.1.1.1", "-x=1.1.1.1"] {
            assert!(HomeDns::parse_rules(bad).is_err(), "{bad}");
        }
        assert_eq!(d.rules_text(), "lan=192.168.1.1, corp.example=10.0.0.1");
        assert!(open_rules(&d).is_empty());
    }

    #[test]
    fn opennic_cannot_take_over_real_endings() {
        let s = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let mut official: Vec<String> = (0..1400).map(|n| format!("tld{n}")).collect();
        official.push("org".into());
        let l = s(&[
            ".",
            "bbs",
            "ORG",
            "chan",
            "geek",
            "libre",
            "o",
            "evil.com",
            "opennic.glue",
            "a b",
        ]);
        let v = wanted(&l, &official).unwrap();
        assert_eq!(
            v,
            ["bbs", "chan", "fur", "geek", "libre", "o", "opennic.glue"]
        );
        assert!(wanted(&s(&["bbs"]), &official).is_none());
        assert!(wanted(&l, &s(&["org"])).is_none());
    }

    #[test]
    fn answers_are_read_and_nonsense_is_not() {
        let q = question(7, "a.bc", A);
        assert_eq!(&q[12..], [1, b'a', 2, b'b', b'c', 0, 0, 1, 0, 1]);
        let mut r = q.clone();
        r[2] = 0x81;
        r[7] = 2;
        r.extend([0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 9, 0, 2, 0xc0, 12]);
        r.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 9, 0, 4, 1, 2, 3, 4]);
        assert_eq!(answers(&r, 7, A), Some((0, vec![vec![1, 2, 3, 4]])));
        assert_eq!(answers(&r, 8, A), None, "an answer to something else");
        assert_eq!(answers(&q, 7, A), None, "a question");
        for n in 0..r.len() {
            let _ = answers(&r[..n], 7, A);
        }
        let mut loops = r.clone();
        loops[12] = 255;
        let _ = answers(&loops, 7, A);
    }
}
