//! The "Ports" layer: say "public port X goes to host:port Y" and Bastion works out the proxying.
//!
//! * `web` entries become HTTP-proxy sites (rpxy), with a managed certificate when one covers the name.
//! * `tcp` / `udp` / `tcp+udp` entries get their own rpxy-l4 instance on that public port (one process per
//!   port, because rpxy-l4 listens on a single port).
//! * A `tcp` entry with a hostname on the public HTTPS port becomes an SNI route in the main L4 proxy
//!   (needs "In front").
//!
//! Everything here is generated from `Config.ports`; the manual proxy tabs stay as they are and the
//! generated parts are merged in at render time, so nothing is ever written into the manual lists.

use crate::{
    acme,
    config::Config,
    l4::{L4Config, Proto, Route},
    paths::Home,
    proxy::{App, ProxyConfig, Tls, Upstream, q},
    service::{Service, Status},
};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt::Write as _, path::PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    #[default]
    Web,
    Tcp,
    Udp,
    Both,
    /// a folder Bastion serves itself (`target` = the folder)
    Site,
}

impl Kind {
    pub const ALL: [Kind; 5] = [Kind::Site, Kind::Web, Kind::Tcp, Kind::Udp, Kind::Both];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Web => "web",
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Both => "tcp+udp",
            Self::Site => "site",
        }
    }
    /// reached by name through the HTTP proxy
    pub fn by_name(self) -> bool {
        matches!(self, Self::Web | Self::Site)
    }
    pub fn parse(s: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|k| k.as_str() == s.trim())
            .unwrap_or_default()
    }
    pub(crate) fn tcp(self) -> bool {
        matches!(self, Self::Tcp | Self::Both)
    }
    pub(crate) fn udp(self) -> bool {
        matches!(self, Self::Udp | Self::Both)
    }
}

fn yes() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Expose {
    pub name: String,
    #[serde(default)]
    pub kind: Kind,
    /// Public port. Ignored for `web` (those share the HTTP proxy's ports).
    #[serde(default)]
    pub public_port: u16,
    /// Where it goes: `host:port`.
    pub target: String,
    /// `web`: the site name. `tcp` on the public HTTPS port: the TLS server name to match.
    #[serde(default)]
    pub hostname: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// web only: also set up the DNS name and the certificate
    #[serde(default)]
    pub auto: bool,
    /// unix seconds after which it closes by itself; 0 = never
    #[serde(default)]
    pub until: u64,
    /// `site` only
    #[serde(default)]
    pub site: crate::sites::SiteOptions,
    /// label that ties things together, see `groups`
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub group: String,
}

impl Expose {
    pub fn expired(&self) -> bool {
        self.until != 0 && crate::ddns::now() >= self.until
    }
    /// Switched on, and its time is not over.
    pub fn active(&self) -> bool {
        self.enabled && !self.expired()
    }
}

/// What a single entry turned into.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Disabled,
    Bad(String),
    /// Served by the HTTP proxy; `https` = a certificate was found.
    Web {
        https: bool,
    },
    /// Served by its own L4 instance on this port.
    Port(u16),
    /// An SNI route inside the main L4 proxy.
    Shared,
}

/// One rpxy-l4 process for one public port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instance {
    pub port: u16,
    pub tcp: Option<String>,
    pub udp: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Plan {
    pub verdicts: Vec<Verdict>,
    pub apps: Vec<App>,
    pub routes: Vec<Route>,
    pub instances: Vec<Instance>,
}

fn split_target(t: &str) -> Option<(&str, u16)> {
    let (h, p) = t.trim().rsplit_once(':')?;
    let p = p.parse::<u16>().ok().filter(|p| *p != 0)?;
    (!h.trim().is_empty()).then_some((h, p))
}

fn slug(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect()
}

/// Work out what the entries need. Never fails: a broken entry is reported in its verdict and skipped.
pub fn plan(h: &Home, cfg: &Config) -> Plan {
    let mut p = Plan::default();
    let mut names: Vec<String> = vec![];
    let mut hosts: Vec<String> = cfg
        .proxy
        .apps
        .iter()
        .map(|a| a.server_name.to_lowercase())
        .collect();
    let mut sni: Vec<String> = cfg
        .l4
        .routes
        .iter()
        .flat_map(|r| r.server_names.iter().map(|s| s.to_lowercase()))
        .collect();
    let mut inst: BTreeMap<u16, Instance> = BTreeMap::new();
    // ports that belong to the proxies themselves
    let mut reserved: Vec<(u16, &str)> = vec![
        (cfg.proxy.listen_port, "the HTTP proxy's port"),
        (cfg.proxy.listen_port_tls, "the HTTPS port"),
    ];
    if cfg.l4.front {
        reserved.push((cfg.l4.rpxy_port, "the HTTP proxy's internal HTTPS port"));
    } else if !cfg.l4.routes.is_empty() {
        reserved.push((cfg.l4.listen_port, "the L4 proxy's port"));
    }
    for e in &cfg.ports {
        let v = (|| -> Result<Verdict, String> {
            if !e.active() {
                return Ok(Verdict::Disabled);
            }
            if e.name.trim().is_empty() {
                return Err("needs a name".into());
            }
            let k = slug(&e.name);
            if names.contains(&k) {
                return Err("another entry has this name".into());
            }
            names.push(k.clone());
            if e.kind == Kind::Site {
                if !std::path::Path::new(&e.target).is_dir() {
                    return Err(format!("the folder {} does not exist", e.target));
                }
            } else if split_target(&e.target).is_none() {
                return Err(format!("target '{}' must look like host:port", e.target));
            }
            let host = e.hostname.trim().to_lowercase();
            if e.kind.by_name() {
                if host.is_empty() {
                    return Err("a web entry needs a hostname".into());
                }
                if hosts.contains(&host) {
                    return Err(format!("the name {host} is already used by another site"));
                }
                hosts.push(host.clone());
                let cert = acme::best(h, cfg, &host);
                p.apps.push(App {
                    name: format!("auto-{k}"),
                    server_name: host,
                    upstreams: vec![Upstream {
                        location: if e.kind == Kind::Site {
                            crate::sites::upstream(cfg)
                        } else {
                            e.target.trim().to_string()
                        },
                        tls: false,
                    }],
                    load_balance: Default::default(),
                    tls: cert.map_or(Tls::Off, |c| Tls::Managed {
                        cert: c.name.clone(),
                    }),
                    https_redirection: true,
                    group: String::new(),
                });
                return Ok(Verdict::Web {
                    https: cert.is_some(),
                });
            }
            if e.public_port == 0 {
                return Err("needs a public port".into());
            }
            if crate::check::forwards_to_itself(e.public_port, &e.target) {
                return Err(format!(
                    "it forwards port {0} to itself; a program already on port {0} needs no row, only your firewall or router opened",
                    e.public_port
                ));
            }
            // sharing the public HTTPS port by TLS server name
            if e.public_port == cfg.proxy.listen_port_tls && !host.is_empty() && e.kind == Kind::Tcp
            {
                if !cfg.l4.front {
                    return Err(format!(
                        "port {} is held by the HTTP proxy: turn on 'In front' on the L4 tab to share it by name",
                        e.public_port
                    ));
                }
                if sni.contains(&host) {
                    return Err(format!("the name {host} already has an L4 route"));
                }
                sni.push(host.clone());
                p.routes.push(Route {
                    name: format!("auto-{k}"),
                    protocol: Proto::Tls,
                    targets: vec![e.target.trim().to_string()],
                    load_balance: Default::default(),
                    server_names: vec![host],
                    alpn: vec![],
                    group: String::new(),
                });
                return Ok(Verdict::Shared);
            }
            if let Some((_, why)) = reserved.iter().find(|(r, _)| *r == e.public_port) {
                return Err(format!("port {} is {why}", e.public_port));
            }
            let slot = inst.entry(e.public_port).or_insert(Instance {
                port: e.public_port,
                tcp: None,
                udp: None,
            });
            let t = e.target.trim().to_string();
            if e.kind.tcp() {
                if slot.tcp.is_some() {
                    return Err(format!(
                        "tcp port {} is already taken by another entry",
                        e.public_port
                    ));
                }
                slot.tcp = Some(t.clone());
            }
            if e.kind.udp() {
                if slot.udp.is_some() {
                    return Err(format!(
                        "udp port {} is already taken by another entry",
                        e.public_port
                    ));
                }
                slot.udp = Some(t);
            }
            Ok(Verdict::Port(e.public_port))
        })();
        p.verdicts.push(v.unwrap_or_else(Verdict::Bad));
    }
    p.instances = inst.into_values().collect();
    p
}

/// The HTTP proxy config including the generated sites. A site whose certificate is switched off
/// gets another one that covers its name, or plain http while there is none.
pub fn effective_proxy(h: &Home, cfg: &Config) -> ProxyConfig {
    let mut c = cfg.proxy.clone();
    for a in &mut c.apps {
        if let Tls::Managed { cert } = &a.tls
            && cfg.certs.iter().any(|x| &x.name == cert && !x.enabled)
        {
            a.tls = acme::best(h, cfg, &a.server_name).map_or(Tls::Off, |b| Tls::Managed {
                cert: b.name.clone(),
            });
        }
    }
    c.apps.extend(plan(h, cfg).apps);
    c
}

/// Names served with each certificate right now.
pub fn cert_users(h: &Home, cfg: &Config) -> BTreeMap<String, Vec<String>> {
    let mut m: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for a in effective_proxy(h, cfg).apps {
        if let Tls::Managed { cert } = a.tls {
            m.entry(cert).or_default().push(a.server_name);
        }
    }
    m
}

/// The main L4 proxy config including generated SNI routes.
pub fn effective_l4(h: &Home, cfg: &Config) -> L4Config {
    let mut c = cfg.l4.clone();
    c.routes.extend(plan(h, cfg).routes);
    c
}

impl Instance {
    pub fn render(&self) -> String {
        let mut o =
            String::from("# Generated by Bastion (Ports). Edit in the dashboard, not here.\n");
        let _ = writeln!(o, "listen_port = {}\nlisten_ipv6 = true", self.port);
        if let Some(t) = &self.tcp {
            let _ = writeln!(o, "tcp_target = [{}]", q(t));
        }
        if let Some(t) = &self.udp {
            let _ = writeln!(o, "udp_target = [{}]", q(t));
        }
        o.push_str("\n[protocols]\n");
        o
    }
    pub fn transports(&self) -> &'static str {
        match (self.tcp.is_some(), self.udp.is_some()) {
            (true, true) => "tcp+udp",
            (true, false) => "tcp",
            _ => "udp",
        }
    }
    fn config_path(&self, h: &Home) -> PathBuf {
        inst_config(h, self.port)
    }
}

fn inst_config(h: &Home, port: u16) -> PathBuf {
    h.run_dir().join(format!("rpxy-l4-{port}.toml"))
}
fn inst_pid(h: &Home, port: u16) -> PathBuf {
    h.run_dir().join(format!("rpxy-l4-{port}.pid"))
}
pub fn inst_log(h: &Home, port: u16) -> PathBuf {
    h.log_dir().join(format!("rpxy-l4-{port}.log"))
}

pub fn instance_status(h: &Home, port: u16) -> Status {
    let Ok(s) = std::fs::read_to_string(inst_pid(h, port)) else {
        return Status::Stopped;
    };
    let Ok(pid) = s.trim().parse::<u32>() else {
        return Status::Stopped;
    };
    let cmd = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    let zombie = stat.rsplit(") ").next().is_some_and(|r| r.starts_with('Z'));
    if !zombie && String::from_utf8_lossy(&cmd).contains("rpxy-l4") {
        Status::Running(pid)
    } else {
        Status::Stopped
    }
}

/// Last lines of an instance's log.
pub fn instance_log(h: &Home, port: u16, n: usize) -> Vec<String> {
    let s = std::fs::read_to_string(inst_log(h, port)).unwrap_or_default();
    let l: Vec<String> = s.lines().map(crate::service::strip_ansi).collect();
    l[l.len().saturating_sub(n)..].to_vec()
}

/// Is something else already listening here? A plain bind test (nothing is sent).
pub fn port_problem(port: u16, udp: bool) -> Option<String> {
    use std::io::ErrorKind::*;
    let r = if udp {
        std::net::UdpSocket::bind(("0.0.0.0", port)).map(drop)
    } else {
        std::net::TcpListener::bind(("0.0.0.0", port)).map(drop)
    };
    match r {
        Ok(()) => None,
        Err(e) if e.kind() == AddrInUse => Some(format!(
            "port {port}/{} is already used by another program",
            if udp { "udp" } else { "tcp" }
        )),
        Err(e) if e.kind() == PermissionDenied => Some(format!(
            "port {port} is below 1024: press F on the Ports tab to allow it (uses sudo once)"
        )),
        Err(e) => Some(format!("port {port}: {e}")),
    }
}

/// Are we refused this port for lack of privileges (ports below 1024)?
pub fn port_denied(port: u16) -> bool {
    matches!(std::net::TcpListener::bind(("0.0.0.0", port)),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied)
}

/// A proxy that should be running but is not, on a port only root may hand out.
pub fn blocked_port(h: &Home, cfg: &Config) -> Option<u16> {
    let p = plan(h, cfg);
    let down = |s: Service| s.status(h) == Status::Stopped;
    let l4 = effective_l4(h, cfg);
    let mut wanted = vec![];
    if !effective_proxy(h, cfg).apps.is_empty() && down(Service::Rpxy) {
        wanted.push(cfg.proxy.listen_port);
    }
    if (cfg.l4.front || !l4.routes.is_empty()) && down(Service::RpxyL4) {
        wanted.push(if cfg.l4.front {
            cfg.proxy.listen_port_tls
        } else {
            cfg.l4.listen_port
        });
    }
    wanted.extend(
        p.instances
            .iter()
            .filter(|i| instance_status(h, i.port) == Status::Stopped)
            .map(|i| i.port),
    );
    if cfg.stalwart.ready() && cfg.stalwart.mail {
        let shut = |p: &u16| !crate::check::answers(&format!("127.0.0.1:{p}"));
        wanted.extend(cfg.stalwart.mail_ports.all().iter().filter(|p| shut(p)));
    }
    let ns = &cfg.nameserver;
    if (ns.home.on || !ns.zones.is_empty()) && down(Service::Hickory) {
        wanted.push(ns.listen_port);
    }
    wanted.into_iter().find(|p| port_denied(*p))
}

/// Let the installed proxy programs use ports below 1024 (`setcap`, as root). The right is lost
/// when a program is replaced, and `blocked_port` then offers this again.
pub fn grant_low_ports(h: &Home, how: crate::selfupdate::Priv) -> Result<String> {
    let mut files = vec![];
    for s in [
        Service::Rpxy,
        Service::RpxyL4,
        Service::Stalwart,
        Service::Hickory,
    ] {
        if let Some(b) = s.binary(h) {
            files.push(std::fs::canonicalize(b)?);
        }
    }
    if files.is_empty() {
        bail!("no proxy is installed yet (HTTP or L4 tab, i)");
    }
    if crate::helper::active() {
        return crate::helper::ask(crate::helper::Job::Ports(files), how);
    }
    allow_low(&files, how)
}

pub(crate) fn allow_low(
    files: &[std::path::PathBuf],
    how: crate::selfupdate::Priv,
) -> Result<String> {
    let mut args: Vec<std::ffi::OsString> = [
        "sh",
        "-c",
        r#"PATH=/usr/sbin:/usr/bin:/sbin:/bin; for f in "$@"; do setcap cap_net_bind_service=+ep "$f" || exit 1; done"#,
        "bastion-setcap",
    ]
    .map(Into::into)
    .into();
    args.extend(files.iter().map(Into::into));
    crate::selfupdate::sudo_run(&args, how).context(
        "could not allow the low ports (is setcap installed? package libcap2-bin or libcap)",
    )?;
    Ok("the programs may now use ports below 1024, like 53, 80 and 443".into())
}

fn start_instance(h: &Home, i: &Instance) -> Result<u32> {
    if let Status::Running(p) = instance_status(h, i.port) {
        return Ok(p);
    }
    let Some(bin) = Service::RpxyL4.binary(h) else {
        bail!("rpxy-l4 is not installed (L4 proxy tab, i)")
    };
    for udp in [false, true] {
        if (udp && i.udp.is_some() || !udp && i.tcp.is_some())
            && let Some(m) = port_problem(i.port, udp)
            // the proxy may have been given the right even though Bastion has not: let it try
            && !port_denied(i.port)
        {
            bail!("{m}");
        }
    }
    let conf = i.config_path(h);
    std::fs::write(&conf, i.render()).with_context(|| format!("writing {}", conf.display()))?;
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(inst_log(h, i.port))?;
    use std::os::unix::process::CommandExt;
    let mut child = std::process::Command::new(bin)
        .arg("--config")
        .arg(&conf)
        .stdin(std::process::Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        .process_group(0)
        .spawn()
        .context("starting rpxy-l4")?;
    let pid = child.id();
    std::fs::write(inst_pid(h, i.port), pid.to_string())?;
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    std::thread::sleep(std::time::Duration::from_millis(400));
    if instance_status(h, i.port) == Status::Stopped {
        bail!(
            "rpxy-l4 on port {} exited at once:\n{}",
            i.port,
            instance_log(h, i.port, 4).join("\n")
        );
    }
    Ok(pid)
}

fn stop_instance(h: &Home, port: u16) {
    use nix::{
        sys::signal::{Signal, kill},
        unistd::Pid,
    };
    if let Status::Running(pid) = instance_status(h, port) {
        let p = Pid::from_raw(pid as i32);
        let _ = kill(p, Signal::SIGTERM);
        for _ in 0..30 {
            std::thread::sleep(std::time::Duration::from_millis(100));
            if instance_status(h, port) == Status::Stopped {
                break;
            }
        }
        if instance_status(h, port) != Status::Stopped {
            let _ = kill(p, Signal::SIGKILL);
        }
    }
    let _ = std::fs::remove_file(inst_pid(h, port));
    let _ = std::fs::remove_file(inst_config(h, port));
}

/// Runs, or did before something ended it.
pub fn instance_known(h: &Home, port: u16) -> bool {
    inst_pid(h, port).exists()
}

pub fn restart_instance(h: &Home, cfg: &Config, port: u16) -> Result<()> {
    if let Some(i) = plan(h, cfg).instances.iter().find(|i| i.port == port) {
        stop_instance(h, port);
        if let Err(e) = start_instance(h, i) {
            // so that the background process tries again
            let _ = std::fs::write(inst_pid(h, port), "0");
            return Err(e);
        }
    }
    Ok(())
}

/// Public ports that have an instance pidfile (running or left over).
fn known_ports(h: &Home) -> Vec<u16> {
    let mut v: Vec<u16> = std::fs::read_dir(h.run_dir())
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.strip_prefix("rpxy-l4-")?
                .strip_suffix(".pid")?
                .parse()
                .ok()
        })
        .collect();
    v.sort_unstable();
    v
}

/// Start again the ports that were open before a reboot. Returns what is still down.
pub fn resume(h: &Home, cfg: &Config) -> Vec<String> {
    let known = known_ports(h);
    plan(h, cfg)
        .instances
        .iter()
        .filter(|i| known.contains(&i.port) && instance_status(h, i.port) == Status::Stopped)
        .filter_map(|i| {
            start_instance(h, i)
                .err()
                .map(|e| format!("port {}: {e:#}", i.port))
        })
        .collect()
}

/// Bring the running proxies in line with the entries: start what is needed, reload what runs,
/// stop what is no longer wanted. Returns one line per thing that happened or went wrong.
pub fn sync(h: &Home, cfg: &Config) -> (bool, Vec<String>) {
    let p = plan(h, cfg);
    let mut out = vec![];
    let mut ok = true;
    for (e, v) in cfg.ports.iter().zip(&p.verdicts) {
        if let Verdict::Bad(m) = v {
            ok = false;
            out.push(format!("{}: {m}", e.name));
        }
    }
    let wanted: Vec<u16> = p.instances.iter().map(|i| i.port).collect();
    for i in &p.instances {
        let was = matches!(instance_status(h, i.port), Status::Running(_));
        match start_instance(h, i) {
            Ok(pid) if !was => out.push(format!(
                "port {} ({}) is open, rpxy-l4 pid {pid}",
                i.port,
                i.transports()
            )),
            Ok(_) => {
                // running: rpxy-l4 reloads this file by itself
                let _ = std::fs::write(i.config_path(h), i.render());
            }
            Err(e) => {
                ok = false;
                out.push(format!("port {}: {e:#}", i.port))
            }
        }
    }
    for port in known_ports(h) {
        if !wanted.contains(&port) {
            stop_instance(h, port);
            out.push(format!("port {port} closed"));
        }
    }
    for (svc, needed) in [
        (Service::Rpxy, !p.apps.is_empty()),
        (Service::RpxyL4, !p.routes.is_empty()),
    ] {
        let running = matches!(svc.status(h), Status::Running(_));
        if let Some(why) = svc.nothing_to_serve(h, cfg) {
            if running {
                let _ = svc.stop(h);
                out.push(format!("{} stopped: {why}", svc.id()));
            }
        } else if running {
            let tls = || {
                std::fs::read_to_string(svc.config_path(h))
                    .is_ok_and(|s| s.contains("listen_port_tls"))
            };
            let had = tls();
            if let Err(e) = svc.write_config(h, cfg) {
                ok = false;
                out.push(format!("{}: {e:#}", svc.id()));
            } else if svc == Service::Rpxy && had != tls() {
                // opening or closing the HTTPS port needs a restart, a reload is not enough
                let _ = svc.stop(h);
                match svc.start(h, cfg) {
                    Ok(_) => out.push("HTTP proxy restarted for HTTPS".into()),
                    Err(e) => {
                        ok = false;
                        out.push(format!("{}: {e:#}", svc.id()));
                    }
                }
            }
        } else if needed {
            match svc.start(h, cfg) {
                Ok(pid) => out.push(format!("{} started, pid {pid}", svc.id())),
                Err(e) => {
                    ok = false;
                    out.push(format!("{}: {e:#}", svc.id()))
                }
            }
        }
    }
    if let Err(e) = crate::stalwart::sync_visitors(h, cfg)
        .and_then(|_| crate::stalwart::sync_files(h, cfg))
        .and_then(|_| crate::mailout::sync(h, cfg))
    {
        ok = false;
        out.push(format!("stalwart: {e:#}"));
    }
    (ok, out)
}

/// One line per entry for `bastion ports`.
pub fn describe(h: &Home, cfg: &Config) -> Vec<String> {
    let p = plan(h, cfg);
    cfg.ports
        .iter()
        .zip(&p.verdicts)
        .map(|(e, v)| {
            let state = match v {
                Verdict::Disabled if e.enabled => "time is over".to_string(),
                Verdict::Disabled => "off".to_string(),
                Verdict::Bad(m) => format!("not applied: {m}"),
                Verdict::Web { https } => format!(
                    "{} via the HTTP proxy ({})",
                    if *https { "https" } else { "http" },
                    status_word(Service::Rpxy.status(h))
                ),
                Verdict::Port(port) => {
                    let s = instance_status(h, *port);
                    let why = (s == Status::Stopped)
                        .then(|| port_problem(*port, e.kind == Kind::Udp))
                        .flatten()
                        .map(|m| format!(": {m}"))
                        .unwrap_or_default();
                    format!("rpxy-l4 on :{port} ({}{why})", status_word(s))
                }
                Verdict::Shared => format!(
                    "SNI route in the L4 proxy ({})",
                    status_word(Service::RpxyL4.status(h))
                ),
            };
            format!(
                "{:<14} {:<8} -> {:<24} {state}{}",
                e.name,
                e.kind.as_str(),
                e.target,
                if e.group.is_empty() {
                    String::new()
                } else {
                    format!("  [{}]", e.group)
                }
            )
        })
        .collect()
}

fn status_word(s: Status) -> &'static str {
    match s {
        Status::Running(_) => "running",
        Status::Stopped => "stopped",
    }
}
