//! Port forwarding on the home router, asked for over UPnP, so nobody has to open the router's own
//! settings. Off until the user says yes ([`RouterConfig::auto`]).
//!
//! * Finds the default gateway's UPnP service (SSDP), and forwards what Bastion serves.
//! * Only ever changes forwards it made itself: they are called `bastion-…` and remembered in
//!   `run/router.json`. A port another device holds is reported, never taken.
//! * Forwards are leased and renewed by the background process, because routers forget them.
//! * UPnP's port forwarding is IPv4. For IPv6 (when dynamic DNS publishes it) the firewall is opened
//!   with IGDv2 pinholes or PCP, if the router has either.

use crate::{
    config::Config,
    ddns::{V6Mode, now},
    http, netinfo,
    paths::Home,
    ports::{self, Verdict},
    proxy::Tls,
};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket},
    time::{Duration, Instant},
};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RouterConfig {
    /// `None` = never decided, so Bastion may suggest it
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto: Option<bool>,
    /// ports left alone although they are served, as `443/tcp`
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub off: Vec<String>,
}

impl RouterConfig {
    pub fn on(&self) -> bool {
        self.auto == Some(true)
    }
}

/// Seconds a forward lasts unless renewed.
const LEASE: u32 = 3600;
/// Look this often whether everything is still there (a rebooted router has forgotten it).
const EVERY: u64 = 300;
const RETRY: u64 = 60;
const HOUR: u64 = 3600;

/// A public port something of ours listens on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Want {
    pub name: String,
    pub port: u16,
    pub udp: bool,
    /// not switched off by the user
    pub on: bool,
}

fn key(port: u16, udp: bool) -> String {
    format!("{port}/{}", if udp { "udp" } else { "tcp" })
}

impl Want {
    pub fn key(&self) -> String {
        key(self.port, self.udp)
    }
    /// What the forward is called on the router.
    pub fn label(&self) -> String {
        let n: String = self
            .name
            .chars()
            .take(24)
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect();
        format!("bastion-{n}-{}", self.port)
    }
}

/// Everything the internet should be able to reach, by port.
pub fn wanted(h: &Home, cfg: &Config) -> Vec<Want> {
    let mut m: BTreeMap<(u16, bool), String> = BTreeMap::new();
    let px = ports::effective_proxy(h, cfg);
    let l4 = ports::effective_l4(h, cfg);
    let mut put = |port: u16, udp: bool, name: &str| {
        m.entry((port, udp)).or_insert_with(|| name.to_string());
    };
    if !px.apps.is_empty() {
        put(px.listen_port, false, "web");
        if px.apps.iter().any(|a| a.tls != Tls::Off) {
            put(px.listen_port_tls, false, "web");
        }
    }
    let l4_port = if cfg.l4.front {
        px.listen_port_tls
    } else {
        l4.listen_port
    };
    for r in &l4.routes {
        put(l4_port, r.protocol.is_udp(), "l4");
    }
    for a in cfg.containers.apps.iter().filter(|a| a.enabled) {
        for (port, _, udp) in a
            .publish
            .iter()
            .filter_map(|p| crate::apps::parse_port(p).ok())
        {
            put(port, udp, &a.name);
        }
    }
    for o in &cfg.plugins.open {
        if cfg.plugins.get(&o.plugin).is_some_and(|p| p.enabled) {
            put(o.port, o.udp, &o.plugin);
        }
    }
    if cfg.stalwart.ready() && cfg.stalwart.mail {
        for p in cfg.stalwart.mail_ports.all() {
            put(p, false, "mail");
        }
    }
    let plan = ports::plan(h, cfg);
    for (e, v) in cfg.ports.iter().zip(&plan.verdicts) {
        if let Verdict::Port(p) = v {
            for udp in [false, true] {
                if if udp { e.kind.udp() } else { e.kind.tcp() } {
                    put(*p, udp, &e.name);
                }
            }
        }
    }
    m.into_iter()
        .map(|((port, udp), name)| Want {
            on: !cfg.router.off.contains(&key(port, udp)),
            name,
            port,
            udp,
        })
        .collect()
}

/// A forward Bastion made, so it can recognise and remove it.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Mine {
    pub port: u16,
    pub udp: bool,
    pub client: String,
    /// as the router repeats it, which may be shortened
    pub desc: String,
    pub at: u64,
    pub lease: u32,
}

/// An opening in the router's IPv6 firewall.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Hole {
    pub port: u16,
    pub udp: bool,
    pub addr: String,
    pub pcp: bool,
    /// UPnP: the router's number for it. PCP: our nonce, in hex.
    pub id: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Row {
    pub key: String,
    pub name: String,
    pub ok: bool,
    pub text: String,
}

/// How incoming IPv6 can be allowed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum V6 {
    /// no IPv6 here, or not looked yet
    #[default]
    Unknown,
    /// only in the router's own settings
    Manual,
    Upnp,
    Pcp,
    /// the router says its IPv6 firewall is off
    Open,
}

/// What was last seen, kept in `run/router.json`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// unix seconds of the last look, 0 = never
    pub checked: u64,
    pub found: bool,
    /// this machine has its own address on the internet: there is no router in front
    pub direct: bool,
    /// why there is no router to talk to, or what else went wrong
    pub message: String,
    pub model: String,
    pub url: String,
    /// the router's own IPv4 address on the internet side
    pub external: String,
    /// this machine's address in the home network
    pub lan: String,
    /// the address the internet sees
    pub public: String,
    pub public_at: u64,
    /// the switch as it was when the router was last changed
    pub applied: bool,
    /// the router refuses leases
    pub permanent: bool,
    pub rows: Vec<Row>,
    pub mine: Vec<Mine>,
    pub v6: V6,
    pub v6_at: u64,
    pub holes: Vec<Hole>,
}

impl State {
    pub fn all_ok(&self) -> bool {
        self.found && self.message.is_empty() && self.rows.iter().all(|r| r.ok)
    }

    /// Why forwarding cannot make this machine reachable, whatever the router says.
    pub fn unreachable(&self) -> Option<String> {
        self.found
            .then(|| unreachable(&self.external, &self.public))?
    }
}

/// Compare the router's address with the one the internet sees (`public`, may be empty).
pub fn unreachable(external: &str, public: &str) -> Option<String> {
    let Some(ip) = external
        .parse::<Ipv4Addr>()
        .ok()
        .filter(|i| !i.is_unspecified())
    else {
        return Some("the router has no IPv4 address on the internet right now".into());
    };
    if is_shared(ip) {
        return Some(format!(
            "your provider shares one IPv4 address between customers (CG-NAT: the router only has {ip}), so forwarding cannot let visitors in. Ask the provider for your own IPv4 address"
        ));
    }
    if ip.is_private() || ip.is_link_local() {
        return Some(format!(
            "the router sits behind another router (it only has {ip}), so visitors stop at that one. Forward the ports there too, or put it in bridge mode"
        ));
    }
    if !public.is_empty() && public != external {
        return Some(format!(
            "the internet sees {public}, but the router has {ip}: another router or a VPN is in between, so forwarding here may not be enough"
        ));
    }
    None
}

fn is_shared(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && o[1] & 0xc0 == 64
}

fn state_path(h: &Home) -> std::path::PathBuf {
    h.run_dir().join("router.json")
}

pub fn load_state(h: &Home) -> State {
    std::fs::read_to_string(state_path(h))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_state(h: &Home, s: &State) -> Result<()> {
    crate::paths::write_private(&state_path(h), &serde_json::to_string_pretty(s)?)
}

// ------------------------------------------------------------ finding it

/// Test hook: the address of a pretend router's description.
fn test_url() -> Option<String> {
    std::env::var("BASTION_IGD").ok()
}

/// The IPv4 default gateway from `/proc/net/route`.
pub fn parse_gateway(route: &str) -> Option<Ipv4Addr> {
    route
        .lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let hex = |s: &str| u32::from_str_radix(s, 16).ok();
            let gw = Ipv4Addr::from(hex(f.get(2)?)?.swap_bytes());
            (hex(f[1])? == 0 && hex(f.get(7)?)? == 0 && !gw.is_unspecified())
                .then(|| (f[6].parse::<u32>().unwrap_or(u32::MAX), gw))
        })
        .min_by_key(|(metric, _)| *metric)
        .map(|(_, gw)| gw)
}

/// `(router, this machine)` in the home network. Sends nothing.
fn lan() -> Option<(Ipv4Addr, Ipv4Addr)> {
    let gw = match test_url() {
        Some(u) => host_of(&u)?.parse().ok()?,
        None => parse_gateway(&std::fs::read_to_string("/proc/net/route").ok()?)?,
    };
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect((gw, 9)).ok()?;
    match s.local_addr().ok()?.ip() {
        IpAddr::V4(me) => Some((gw, me)),
        _ => None,
    }
}

/// The host in `http://host[:port]/…`.
fn host_of(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("http://")?;
    let auth = rest.split(['/', '?', '#']).next()?;
    if auth.contains('@') {
        return None;
    }
    Some(auth.rsplit_once(':').map_or(auth, |(h, _)| h))
}

/// The description address in an SSDP answer.
pub fn ssdp_location(answer: &str) -> Option<String> {
    answer.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case("location")
            .then(|| v.trim().to_string())
    })
}

/// Ask the gateway for its UPnP description. Only the gateway itself is believed.
fn discover(gw: Ipv4Addr, me: Ipv4Addr) -> Result<String> {
    if let Some(u) = test_url() {
        return Ok(u);
    }
    let s = UdpSocket::bind((me, 0))?;
    for v in [2, 1] {
        let m = format!(
            "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:{v}\r\n\r\n"
        );
        // asked directly too: firewalls drop answers to a multicast question
        for to in [Ipv4Addr::new(239, 255, 255, 250), gw] {
            let _ = s.send_to(m.as_bytes(), (to, 1900));
        }
    }
    let mut end = Instant::now() + Duration::from_millis(2500);
    let mut found = None;
    let mut buf = [0u8; 2048];
    while let Some(left) = end
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
    {
        s.set_read_timeout(Some(left))?;
        let Ok((n, from)) = s.recv_from(&mut buf) else {
            continue;
        };
        let text = String::from_utf8_lossy(&buf[..n]);
        let Some(url) = ssdp_location(&text) else {
            continue;
        };
        if from.ip() != IpAddr::V4(gw) || host_of(&url) != Some(gw.to_string().as_str()) {
            continue;
        }
        if text.contains("InternetGatewayDevice:2") {
            return Ok(url);
        }
        if found.is_none() {
            found = Some(url);
            end = end.min(Instant::now() + Duration::from_millis(700));
        }
    }
    found.with_context(|| {
        format!("the router ({gw}) does not answer to UPnP: it has none, or it is switched off in its settings")
    })
}

// -------------------------------------------------------- talking to it

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Text from the network, fit to be shown in a terminal.
fn tidy(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(60)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Contents of every `<name>` element (any namespace prefix), in order. Enough for UPnP's flat XML.
pub(crate) fn elements<'a>(xml: &'a str, name: &str) -> Vec<&'a str> {
    let mut out = vec![];
    let mut at = 0;
    while let Some(i) = xml[at..].find('<') {
        let start = at + i + 1;
        let Some(end) = xml[start..].find('>').map(|e| start + e) else {
            break;
        };
        at = end + 1;
        let full = xml[start..end].split_whitespace().next().unwrap_or("");
        if full.starts_with(['/', '?', '!']) || full.rsplit(':').next() != Some(name) {
            continue;
        }
        if let Some(e) = xml[at..].find(&format!("</{full}>")) {
            out.push(&xml[at..at + e]);
            at += e;
        }
    }
    out
}

pub(crate) fn element(xml: &str, name: &str) -> Option<String> {
    elements(xml, name)
        .first()
        .map(|s| unescape(s.trim()))
        .filter(|s| !s.is_empty())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Control {
    pub url: String,
    pub service: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Description {
    pub model: String,
    /// port forwarding, best first
    pub wan: Vec<Control>,
    /// IGDv2's IPv6 firewall
    pub v6: Option<Control>,
}

/// Read a router's description. Addresses leading to another machine are ignored.
pub fn parse_description(url: &str, xml: &str) -> Description {
    let host = host_of(url).unwrap_or_default();
    let base = element(xml, "URLBase")
        .filter(|b| host_of(b) == Some(host))
        .unwrap_or_else(|| url.to_string());
    let origin = {
        let rest = base.trim_start_matches("http://");
        format!("http://{}", rest.split('/').next().unwrap_or(rest))
    };
    let mut d = Description::default();
    let mut ppp = vec![];
    for s in elements(xml, "service") {
        let (Some(service), Some(path)) = (element(s, "serviceType"), element(s, "controlURL"))
        else {
            continue;
        };
        let url = if path.starts_with("http://") {
            path
        } else if path.contains("://") {
            continue;
        } else {
            format!("{origin}/{}", path.trim_start_matches('/'))
        };
        if host_of(&url) != Some(host) || service.contains(['"', '\r', '\n', '<']) {
            continue;
        }
        let c = Control { url, service };
        if c.service.contains(":WANIPConnection:") {
            d.wan.push(c);
        } else if c.service.contains(":WANPPPConnection:") {
            ppp.push(c);
        } else if c.service.contains(":WANIPv6FirewallControl:") {
            d.v6 = Some(c);
        }
    }
    d.wan.extend(ppp);
    let maker = tidy(&element(xml, "manufacturer").unwrap_or_default());
    let model = tidy(
        &element(xml, "modelName")
            .or_else(|| element(xml, "friendlyName"))
            .unwrap_or_default(),
    );
    d.model = if model.to_lowercase().contains(&maker.to_lowercase()) {
        model
    } else {
        format!("{maker} {model}").trim().to_string()
    };
    d
}

/// The router understood the question and said no.
#[derive(Debug)]
struct Refused {
    code: u32,
    text: String,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self.code {
            606 => write!(
                f,
                "the router does not allow it (606): look for a UPnP permission in its settings"
            ),
            718 => write!(f, "another device already uses this port on the router"),
            c => write!(f, "the router refused: {} ({c})", self.text),
        }
    }
}
impl std::error::Error for Refused {}

fn code(e: &anyhow::Error) -> Option<u32> {
    e.downcast_ref::<Refused>().map(|r| r.code)
}

const CURL: [&str; 6] = [
    "--noproxy",
    "*",
    "--max-time",
    "6",
    "--max-filesize",
    "500000",
];

fn soap(c: &Control, action: &str, args: &[(&str, &str)]) -> Result<String> {
    let args: String = args
        .iter()
        .map(|(k, v)| format!("<{k}>{}</{k}>", escape(v)))
        .collect();
    let body = format!(
        "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:{action} xmlns:u=\"{0}\">{args}</u:{action}></s:Body></s:Envelope>",
        c.service
    );
    let act = format!("\"{}#{action}\"", c.service);
    let h = [
        ("Content-Type", "text/xml; charset=\"utf-8\""),
        ("SOAPAction", act.as_str()),
    ];
    let r = http::request("POST", &c.url, &h, Some(&body), &CURL)
        .context("the router stopped answering")?;
    // some routers send their refusals with "200 OK", so the text decides
    if let Some(code) = element(&r.body, "errorCode").and_then(|c| c.parse().ok()) {
        return Err(Refused {
            code,
            text: tidy(&element(&r.body, "errorDescription").unwrap_or_default()),
        }
        .into());
    }
    if !r.ok() || element(&r.body, "Fault").is_some() {
        bail!("the router refused without a reason (HTTP {})", r.status);
    }
    Ok(r.body)
}

/// A forward as the router lists it.
#[derive(Clone, Debug)]
struct Entry {
    client: String,
    port: u16,
    desc: String,
    enabled: bool,
}

struct Igd {
    url: String,
    model: String,
    wan: Control,
    v6: Option<Control>,
    external: String,
}

fn proto(udp: bool) -> &'static str {
    if udp { "UDP" } else { "TCP" }
}

impl Igd {
    fn open(url: &str) -> Result<Self> {
        let r = http::get(url, &[], &CURL).context("reading the router's description")?;
        if !r.ok() {
            bail!("the router's description answers HTTP {}", r.status);
        }
        let d = parse_description(url, &r.body);
        // several connections may be listed; the live one has an address
        let mut best: Option<(Control, String)> = None;
        for c in d.wan {
            let ip = soap(&c, "GetExternalIPAddress", &[])
                .ok()
                .and_then(|b| element(&b, "NewExternalIPAddress"))
                .map(|s| tidy(&s))
                .unwrap_or_default();
            let live = ip.parse::<Ipv4Addr>().is_ok_and(|i| !i.is_unspecified());
            if live || best.is_none() {
                best = Some((c, ip));
            }
            if live {
                break;
            }
        }
        let (wan, external) =
            best.context("the router answers to UPnP but offers no port forwarding")?;
        Ok(Self {
            url: url.into(),
            model: d.model,
            wan,
            v6: d.v6,
            external,
        })
    }

    fn get(&self, port: u16, udp: bool) -> Result<Option<Entry>> {
        let r = soap(
            &self.wan,
            "GetSpecificPortMappingEntry",
            &[
                ("NewRemoteHost", ""),
                ("NewExternalPort", &port.to_string()),
                ("NewProtocol", proto(udp)),
            ],
        );
        match r {
            Ok(b) => Ok(Some(Entry {
                client: tidy(&element(&b, "NewInternalClient").unwrap_or_default()),
                port: element(&b, "NewInternalPort")
                    .and_then(|p| p.parse().ok())
                    .unwrap_or(0),
                desc: tidy(&element(&b, "NewPortMappingDescription").unwrap_or_default()),
                enabled: element(&b, "NewEnabled").is_none_or(|e| e != "0"),
            })),
            Err(e) if code(&e) == Some(714) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn add(&self, w: &Want, me: &str, lease: u32) -> Result<()> {
        let port = w.port.to_string();
        soap(
            &self.wan,
            "AddPortMapping",
            &[
                ("NewRemoteHost", ""),
                ("NewExternalPort", &port),
                ("NewProtocol", proto(w.udp)),
                ("NewInternalPort", &port),
                ("NewInternalClient", me),
                ("NewEnabled", "1"),
                ("NewPortMappingDescription", &w.label()),
                ("NewLeaseDuration", &lease.to_string()),
            ],
        )
        .map(|_| ())
    }

    fn delete(&self, port: u16, udp: bool) -> Result<()> {
        let r = soap(
            &self.wan,
            "DeletePortMapping",
            &[
                ("NewRemoteHost", ""),
                ("NewExternalPort", &port.to_string()),
                ("NewProtocol", proto(udp)),
            ],
        );
        match r {
            Err(e) if code(&e) != Some(714) => Err(e),
            _ => Ok(()),
        }
    }
}

impl Mine {
    fn is(&self, e: &Entry) -> bool {
        e.client == self.client && e.port == self.port && e.desc == self.desc
    }
}

fn who(e: &Entry) -> String {
    if e.desc.is_empty() {
        e.client.clone()
    } else {
        format!("{} ('{}')", e.client, e.desc)
    }
}

/// Make sure one port is forwarded here. Returns what to show; an error means it is not.
fn forward(igd: &Igd, w: &Want, me: &str, st: &mut State, change: bool) -> Result<String> {
    let at = st
        .mine
        .iter()
        .position(|m| (m.port, m.udp) == (w.port, w.udp));
    let known = at.map(|i| st.mine[i].clone());
    if let Some(e) = igd.get(w.port, w.udp)? {
        let here = e.client == me && e.port == w.port;
        let ours = known.as_ref().is_some_and(|m| m.is(&e))
            || (e.client == me && e.desc.starts_with("bastion-"));
        if here && e.enabled && !ours {
            // stays the property of whoever made it
            st.mine.retain(|m| (m.port, m.udp) != (w.port, w.udp));
            return Ok(format!("already forwarded here by '{}'", e.desc));
        }
        if !ours {
            bail!(
                "the router sends this port to {}; remove that forward first, or switch this port off here",
                who(&e)
            );
        }
        let fresh = known.as_ref().is_some_and(|m| {
            m.is(&e) && (m.lease == 0 || now().saturating_sub(m.at) < u64::from(m.lease / 2))
        });
        if here && e.enabled && (fresh || !change) {
            return Ok("forwarded".into());
        }
        if change && !here {
            igd.delete(w.port, w.udp)?;
        }
    }
    if !change {
        bail!("not forwarded");
    }
    let mut lease = if st.permanent { 0 } else { LEASE };
    if let Err(e) = igd.add(w, me, lease) {
        // no answer, not allowed, or taken: asking differently does not help
        if lease == 0 || matches!(code(&e), None | Some(606 | 718)) {
            return Err(e);
        }
        lease = 0;
        igd.add(w, me, lease)?;
        st.permanent = true;
    }
    let desc = match igd.get(w.port, w.udp) {
        Ok(Some(e)) if e.client == me => e.desc,
        Ok(_) => bail!("the router said yes, but does not list it"),
        Err(_) => w.label(),
    };
    st.mine.retain(|m| (m.port, m.udp) != (w.port, w.udp));
    st.mine.push(Mine {
        port: w.port,
        udp: w.udp,
        client: me.into(),
        desc,
        at: now(),
        lease,
    });
    Ok("forwarded".into())
}

/// Remove the forwards we made that are no longer wanted. What cannot be removed now stays noted.
fn retract(igd: &Igd, st: &mut State, keep: &[Want]) -> Result<()> {
    let mut left = vec![];
    let mut err = None;
    for m in std::mem::take(&mut st.mine) {
        if keep.iter().any(|w| (w.port, w.udp) == (m.port, m.udp)) {
            left.push(m);
            continue;
        }
        let r = match igd.get(m.port, m.udp) {
            // gone, or replaced by somebody else's
            Ok(None) => Ok(()),
            Ok(Some(e)) if !m.is(&e) => Ok(()),
            Ok(Some(_)) => igd.delete(m.port, m.udp),
            Err(e) => Err(e),
        };
        if let Err(e) = r {
            err = Some(e.context(format!("closing port {}", key(m.port, m.udp))));
            left.push(m);
        }
    }
    st.mine = left;
    err.map_or(Ok(()), Err)
}

// ----------------------------------------------------------------- IPv6

/// The IPv6 address dynamic DNS publishes for this machine, if any.
fn v6_target(cfg: &Config) -> Option<Ipv6Addr> {
    let e = cfg
        .ddns
        .entries
        .iter()
        .find(|e| e.enabled && e.ipv6 != V6Mode::Off)?;
    netinfo::global_ipv6((!e.iface.is_empty()).then_some(&e.iface)).map(|x| x.0)
}

/// The router's IPv6 address (link-local, so with its interface) from `/proc/net/ipv6_route`.
fn v6_gateway() -> Option<SocketAddrV6> {
    if let Ok(t) = std::env::var("BASTION_PCP") {
        return t.parse().ok();
    }
    let s = std::fs::read_to_string("/proc/net/ipv6_route").ok()?;
    s.lines().find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        let gw = u128::from_str_radix(f.get(4)?, 16).ok()?;
        let dev = f.get(9)?;
        if u128::from_str_radix(f[0], 16).ok()? != 0 || f[1] != "00" || gw == 0 || *dev == "lo" {
            return None;
        }
        let idx = std::fs::read_to_string(format!("/sys/class/net/{dev}/ifindex")).ok()?;
        Some(SocketAddrV6::new(
            gw.into(),
            5351,
            0,
            idx.trim().parse().ok()?,
        ))
    })
}

/// One PCP exchange (RFC 6887). `opcode` 0 = "are you there", 1 = MAP with its 36 bytes.
fn pcp(gw: SocketAddrV6, me: Ipv6Addr, opcode: u8, lifetime: u32, map: &[u8]) -> Result<()> {
    let s = UdpSocket::bind(SocketAddr::from((me, 0)))?;
    s.connect(gw)?;
    let mut m = vec![2, opcode, 0, 0];
    m.extend(lifetime.to_be_bytes());
    m.extend(me.octets());
    m.extend(map);
    let mut buf = [0u8; 1100];
    for wait in [400, 900] {
        s.send(&m)?;
        let end = Instant::now() + Duration::from_millis(wait);
        while let Some(left) = end
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
        {
            s.set_read_timeout(Some(left))?;
            let Ok(n) = s.recv(&mut buf) else { break };
            // version, answer bit + opcode, and for MAP the nonce must match
            if n < 24
                || buf[0] != 2
                || buf[1] != 0x80 | opcode
                || (!map.is_empty() && buf.get(24..36) != map.get(..12))
            {
                continue;
            }
            if buf[3] != 0 {
                return Err(Refused {
                    code: u32::from(buf[3]),
                    text: "PCP".into(),
                }
                .into());
            }
            return Ok(());
        }
    }
    bail!("the router does not answer to PCP")
}

/// The body of a PCP MAP request for the same port on both sides.
pub fn pcp_map(nonce: [u8; 12], port: u16, udp: bool, me: Ipv6Addr) -> Vec<u8> {
    let mut b = nonce.to_vec();
    b.extend([if udp { 17 } else { 6 }, 0, 0, 0]);
    b.extend(port.to_be_bytes());
    b.extend(port.to_be_bytes());
    b.extend(me.octets());
    b
}

fn nonce_of(hex: &str) -> Option<[u8; 12]> {
    let mut n = [0u8; 12];
    for (i, b) in n.iter_mut().enumerate() {
        *b = u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(n)
}

fn v6_way(igd: Option<&Igd>, me: Ipv6Addr) -> V6 {
    if let Some(c) = igd.and_then(|i| i.v6.as_ref())
        && let Ok(b) = soap(c, "GetFirewallStatus", &[])
    {
        let yes = |k: &str| element(&b, k).is_some_and(|v| v == "1" || v == "true");
        if !yes("FirewallEnabled") {
            return V6::Open;
        }
        if yes("InboundPinholeAllowed") {
            return V6::Upnp;
        }
    }
    match v6_gateway() {
        Some(gw) if pcp(gw, me, 0, 0, &[]).is_ok() => V6::Pcp,
        _ => V6::Manual,
    }
}

fn open_hole(
    igd: Option<&Igd>,
    way: V6,
    old: Option<&Hole>,
    w: &Want,
    me: Ipv6Addr,
) -> Result<Hole> {
    let mut hole = Hole {
        port: w.port,
        udp: w.udp,
        addr: me.to_string(),
        pcp: way == V6::Pcp,
        id: old.map(|h| h.id.clone()).unwrap_or_default(),
    };
    let lease = LEASE.to_string();
    if way == V6::Pcp {
        let nonce = nonce_of(&hole.id).unwrap_or_else(|| {
            use rand_core::RngCore;
            let mut n = [0u8; 12];
            rand_core::OsRng.fill_bytes(&mut n);
            n
        });
        hole.id = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let gw = v6_gateway().context("no IPv6 router")?;
        pcp(gw, me, 1, LEASE, &pcp_map(nonce, w.port, w.udp, me))?;
        return Ok(hole);
    }
    let c = igd
        .and_then(|i| i.v6.as_ref())
        .context("the router stopped answering")?;
    if !hole.id.is_empty()
        && soap(
            c,
            "UpdatePinhole",
            &[("UniqueID", &hole.id), ("NewLeaseTime", &lease)],
        )
        .is_ok()
    {
        return Ok(hole);
    }
    let r = soap(
        c,
        "AddPinhole",
        &[
            ("RemoteHost", ""),
            ("RemotePort", "0"),
            ("InternalClient", &hole.addr),
            ("InternalPort", &w.port.to_string()),
            ("Protocol", if w.udp { "17" } else { "6" }),
            ("LeaseTime", &lease),
        ],
    )?;
    hole.id = element(&r, "UniqueID").context("the router gave the IPv6 opening no number")?;
    Ok(hole)
}

fn close_hole(igd: Option<&Igd>, x: &Hole) -> Result<()> {
    if !x.pcp {
        let c = igd
            .and_then(|i| i.v6.as_ref())
            .context("the router stopped answering")?;
        return match soap(c, "DeletePinhole", &[("UniqueID", &x.id)]) {
            Err(e) if code(&e) != Some(704) => Err(e),
            _ => Ok(()),
        };
    }
    let me: Ipv6Addr = x.addr.parse()?;
    let nonce = nonce_of(&x.id).context("unreadable note")?;
    let gw = v6_gateway().context("no IPv6 router")?;
    pcp(gw, me, 1, 0, &pcp_map(nonce, x.port, x.udp, me))
}

/// Returns the first thing that went wrong.
fn holes(igd: Option<&Igd>, cfg: &Config, st: &mut State, wants: &[Want]) -> Result<()> {
    let target = v6_target(cfg).filter(|_| matches!(st.v6, V6::Upnp | V6::Pcp));
    let mut err = None;
    let mut next = vec![];
    if let Some(me) = target {
        for w in wants {
            let old = st.holes.iter().find(|x| {
                (x.port, x.udp, x.pcp) == (w.port, w.udp, st.v6 == V6::Pcp)
                    && x.addr == me.to_string()
            });
            match open_hole(igd, st.v6, old, w, me) {
                Ok(x) => next.push(x),
                Err(e) => {
                    err = Some(e.context(format!("IPv6 port {}", w.port)));
                    next.extend(old.cloned());
                }
            }
        }
    }
    for x in &st.holes {
        let kept = next
            .iter()
            .any(|n| (n.port, n.udp, &n.addr, n.pcp) == (x.port, x.udp, &x.addr, x.pcp));
        // one that cannot be closed runs out by itself within the hour
        if !kept {
            let _ = close_hole(igd, x);
        }
    }
    st.holes = next;
    err.map_or(Ok(()), Err)
}

// ------------------------------------------------------------ the whole

/// Bring the router in line with what Bastion serves (or, switched off, take back what we asked for).
pub fn sync(h: &Home) -> Result<State> {
    run(h, true)
}

/// See what the router forwards now, changing nothing.
pub fn look(h: &Home) -> Result<State> {
    run(h, false)
}

fn run(h: &Home, change: bool) -> Result<State> {
    h.ensure()?;
    let lock = std::fs::File::create(h.run_dir().join("router.lock"))?;
    lock.lock()?;
    // read after waiting, so an older request never undoes a newer one
    let cfg = Config::load(h)?;
    let on = cfg.router.on();
    let mut st = load_state(h);
    st.checked = now();
    st.message.clear();
    if change {
        st.applied = on;
    }
    let all: Vec<Want> = wanted(h, &cfg).into_iter().filter(|w| w.on).collect();
    let r = talk(&cfg, &mut st, &all, change, on);
    if let Err(e) = r {
        st.message = format!("{e:#}");
        // no UPnP, but the router may still do PCP
        if !st.found
            && !st.direct
            && st.v6 == V6::Unknown
            && lan().is_some()
            && let Some((ip, ..)) = netinfo::global_ipv6(None)
        {
            st.v6 = v6_way(None, ip);
            st.v6_at = now();
        }
        if !st.found {
            st.rows = all
                .iter()
                .map(|w| Row {
                    key: w.key(),
                    name: w.name.clone(),
                    ok: false,
                    text: "unknown: no answer from the router".into(),
                })
                .collect();
        }
    }
    save_state(h, &st)?;
    Ok(st)
}

fn talk(cfg: &Config, st: &mut State, all: &[Want], change: bool, on: bool) -> Result<()> {
    st.found = false;
    let (gw, me) = lan().context("this machine has no IPv4 router")?;
    st.lan = me.to_string();
    st.direct = test_url().is_none() && !me.is_private() && !is_shared(me);
    if st.direct {
        st.rows.clear();
        bail!("this machine is directly on the internet ({me}); there is no router to set up");
    }
    // the address last used, unless the router changed
    let igd = (host_of(&st.url) == Some(gw.to_string().as_str()))
        .then(|| Igd::open(&st.url).ok())
        .flatten();
    let igd = match igd {
        Some(i) => i,
        None => Igd::open(&discover(gw, me)?)?,
    };
    st.found = true;
    if igd.url != st.url {
        st.permanent = false;
    }
    st.url = igd.url.clone();
    st.model = igd.model.clone();
    if igd.external != st.external || now().saturating_sub(st.public_at) >= HOUR {
        st.external = igd.external.clone();
        st.public.clear();
        // no need to ask the internet when the router's own address already says it cannot work
        if unreachable(&st.external, "").is_none() {
            st.public = crate::ddns::lookup_v4(&cfg.ddns.ip_lookup_url).unwrap_or_default();
        }
        st.public_at = now();
    }
    let keep: &[Want] = if on { all } else { &[] };
    let mut problem = if change {
        retract(&igd, st, keep).err()
    } else {
        None
    };
    st.rows = all
        .iter()
        .map(|w| {
            let r = forward(&igd, w, &me.to_string(), st, change && on);
            Row {
                key: w.key(),
                name: w.name.clone(),
                ok: r.is_ok(),
                text: r.unwrap_or_else(|e| format!("{e:#}")),
            }
        })
        .collect();
    match v6_target(cfg).or_else(|| netinfo::global_ipv6(None).map(|x| x.0)) {
        // no address right now, e.g. just after booting: what was found out still holds
        None => {}
        Some(ip) if st.v6 == V6::Unknown || now().saturating_sub(st.v6_at) >= HOUR => {
            st.v6 = v6_way(Some(&igd), ip);
            st.v6_at = now();
        }
        Some(_) => {}
    }
    if change && let Err(e) = holes(Some(&igd), cfg, st, keep) {
        problem.get_or_insert(e);
    }
    problem.map_or(Ok(()), Err)
}

/// Should an entry whose IPv6 is on "auto" publish it?
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum V6Verdict {
    Yes(String),
    No(String),
    Unknown,
}

pub fn v6_verdict(h: &Home, cfg: &Config, e: &crate::ddns::Entry) -> V6Verdict {
    let ports: Vec<u16> = wanted(h, cfg)
        .iter()
        .filter(|w| w.on && !w.udp)
        .map(|w| w.port)
        .collect();
    judge_v6(e.ipv4, &load_state(h), &ports)
}

/// Browsers try IPv6 first, so an address nobody can reach is worse than none.
pub fn judge_v6(ipv4: bool, st: &State, ports: &[u16]) -> V6Verdict {
    if !ipv4 {
        return V6Verdict::Yes("this name has no IPv4 address, so it is the only way in".into());
    }
    if st.direct {
        return V6Verdict::Yes("this machine is directly on the internet".into());
    }
    // behind CG-NAT or a second router IPv4 visitors cannot get in anyway
    if st
        .external
        .parse::<Ipv4Addr>()
        .is_ok_and(|i| is_shared(i) || i.is_private())
    {
        return V6Verdict::Yes(
            "visitors cannot get in over IPv4 here, so it is the only chance".into(),
        );
    }
    match st.v6 {
        V6::Unknown => V6Verdict::Unknown,
        V6::Open => V6Verdict::Yes("the router lets visitors in over IPv6".into()),
        V6::Manual => V6Verdict::No(
            "the router blocks visitors on IPv6 and cannot be asked to let them in, so IPv4 is used"
                .into(),
        ),
        V6::Upnp | V6::Pcp => {
            let open = |p: &u16| st.holes.iter().any(|x| x.port == *p && !x.udp);
            if !ports.is_empty() && ports.iter().all(open) {
                V6Verdict::Yes("the router opened its IPv6 firewall for it".into())
            } else {
                V6Verdict::No(
                    "the router's IPv6 firewall is closed; Bastion can open it (Ports tab, u, a)"
                        .into(),
                )
            }
        }
    }
}

/// Time to find out how the router treats IPv6, for entries that leave it to Bastion?
pub fn look_due(h: &Home, cfg: &Config) -> bool {
    let st = load_state(h);
    let wait = if st.found || st.direct { HOUR } else { EVERY };
    !cfg.router.on()
        && cfg
            .ddns
            .entries
            .iter()
            .any(|e| e.enabled && e.ipv6 == V6Mode::Auto)
        && now().saturating_sub(st.checked) >= wait
}

/// Is it time for [`sync`]? Asks nobody.
pub fn due(h: &Home, cfg: &Config) -> bool {
    let st = load_state(h);
    let left = !st.mine.is_empty() || !st.holes.is_empty();
    let age = now().saturating_sub(st.checked);
    if !cfg.router.on() {
        return left && age >= RETRY;
    }
    let all: Vec<Want> = wanted(h, cfg).into_iter().filter(|w| w.on).collect();
    if all.is_empty() {
        return left && age >= RETRY;
    }
    if !st.applied {
        return true;
    }
    let same = all.len() == st.rows.len()
        && all
            .iter()
            .zip(&st.rows)
            .all(|(w, r)| (w.key(), &w.name) == (r.key.clone(), &r.name));
    let moved = lan().is_some_and(|(_, me)| me.to_string() != st.lan);
    if !same || moved {
        return age >= 10;
    }
    age >= if st.found && !st.all_ok() {
        RETRY
    } else {
        EVERY
    }
}

/// After the entries changed: update the router when that is switched on, or, while the user has not
/// decided, find out whether it could be. Returns a problem worth telling.
pub fn after_change(h: &Home, cfg: &Config) -> Option<String> {
    let st = load_state(h);
    if cfg.router.on() || !st.mine.is_empty() || !st.holes.is_empty() {
        return match sync(h) {
            Ok(s) => problems(&s, cfg.router.on()).into_iter().next(),
            Err(e) => Some(format!("router: {e:#}")),
        };
    }
    if cfg.router.auto.is_none() && wanted(h, cfg).iter().any(|w| w.on) {
        let _ = look(h);
    }
    None
}

/// What is wrong, in words for the user.
pub fn problems(st: &State, on: bool) -> Vec<String> {
    let mut v = vec![];
    if !st.message.is_empty() {
        v.push(format!("router: {}", st.message));
    }
    if on && st.found {
        for r in st.rows.iter().filter(|r| !r.ok) {
            v.push(format!("router: port {} ({}): {}", r.key, r.name, r.text));
        }
        if !st.rows.is_empty() {
            v.extend(st.unreachable().map(|m| format!("router: {m}")));
        }
    }
    v
}

/// One line about incoming IPv6.
pub fn v6_note(st: &State) -> &'static str {
    match st.v6 {
        V6::Unknown => "",
        V6::Manual => {
            "IPv6: this router cannot be asked to let visitors in over IPv6; that is only possible in its own settings"
        }
        V6::Upnp | V6::Pcp if st.holes.is_empty() => {
            "IPv6: can be opened too; Bastion does it when dynamic DNS publishes an IPv6 address"
        }
        V6::Upnp | V6::Pcp => "IPv6: opened for the same ports",
        V6::Open => "IPv6: the router says its IPv6 firewall is off, so nothing needs opening",
    }
}

/// Switch one served port (`443/tcp`) on or off.
pub fn set_port(cfg: &mut Config, h: &Home, port: &str, on: bool) -> Result<()> {
    let port = port.trim().to_lowercase();
    let served = wanted(h, cfg);
    if !served.iter().any(|w| w.key() == port) {
        bail!(
            "nothing is served on '{port}' (one of: {})",
            served.iter().map(Want::key).collect::<Vec<_>>().join(", ")
        );
    }
    cfg.router.off.retain(|k| *k != port);
    if !on {
        cfg.router.off.push(port);
    }
    Ok(())
}

/// The whole picture as text, for `bastion router`.
pub fn describe(h: &Home, cfg: &Config, st: &State) -> Vec<String> {
    let mut v = vec![format!(
        "Router (UPnP): {}",
        if cfg.router.on() { "automatic" } else { "off" }
    )];
    if st.found {
        v.push(format!(
            "{} · internet address {} · this machine {}",
            st.model, st.external, st.lan
        ));
    }
    if !st.message.is_empty() {
        v.push(format!("! {}", st.message));
    }
    for w in wanted(h, cfg) {
        let r = st.rows.iter().find(|r| r.key == w.key());
        v.push(format!(
            "  {} {:<10} {:<14} {}",
            match r {
                _ if !w.on => "–",
                Some(r) if r.ok => "✓",
                _ if !cfg.router.on() => "–",
                _ => "✗",
            },
            w.key(),
            w.name,
            if w.on {
                r.map_or("not checked yet", |r| r.text.as_str())
            } else {
                "switched off here"
            }
        ));
    }
    v.extend(st.unreachable().map(|m| format!("! {m}")));
    let note = v6_note(st);
    if !note.is_empty() {
        v.push(note.into());
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pcp_asks_and_believes_only_matching_answers() {
        let Ok(srv) = UdpSocket::bind("[::1]:0") else {
            return; // no IPv6 on this machine
        };
        let SocketAddr::V6(at) = srv.local_addr().unwrap() else {
            unreachable!()
        };
        let t = std::thread::spawn(move || {
            let mut b = [0u8; 100];
            for code in [0u8, 2] {
                let (n, from) = srv.recv_from(&mut b).unwrap();
                assert_eq!((n, b[0], b[1]), (60, 2, 1));
                let mut wrong = b[..n].to_vec();
                wrong[1] = 0x81;
                wrong[24] ^= 1; // somebody else's nonce
                srv.send_to(&wrong, from).unwrap();
                let mut right = b[..n].to_vec();
                right[1] = 0x81;
                right[3] = code;
                srv.send_to(&right, from).unwrap();
            }
        });
        let me = Ipv6Addr::LOCALHOST;
        let map = pcp_map([9; 12], 443, false, me);
        assert!(pcp(at, me, 1, LEASE, &map).is_ok());
        assert_eq!(code(&pcp(at, me, 1, LEASE, &map).unwrap_err()), Some(2));
        t.join().unwrap();
        assert_eq!(nonce_of("090909090909090909090909"), Some([9; 12]));
    }
}
