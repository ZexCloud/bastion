//! "Does it actually work?" Two layers:
//!
//! * [`warnings`]: settings that look valid but cannot work, found without leaving the machine,
//!   most with a one-key [`Fix`].
//! * [`doctor`]: follows each website and port from its name to the app and stops at the first
//!   broken link.

use crate::{
    acme::{self, CertEntry},
    config::Config,
    ddns::V6Mode,
    dnsprov::Provider,
    paths::Home,
    ports::{self, Kind, Verdict},
    proxy::Tls,
    service::{Service, Status},
};
use anyhow::{Context, Result};
use std::{
    net::{IpAddr, TcpStream, ToSocketAddrs},
    time::Duration,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fix {
    /// give a plain-http site the certificate that already covers it
    UseCert {
        site: String,
        cert: String,
    },
    FrontOff,
    AddDomain {
        cert: String,
        domain: String,
    },
    RealCa {
        cert: String,
    },
    /// `*.name` as a dynamic DNS host: update `name` and keep a wildcard record for it
    WildcardHost {
        entry: String,
    },
    RemovePort {
        name: String,
    },
    /// 0.0.0.0 as a target becomes 127.0.0.1
    LocalTargets,
    StartDaemon,
    InstallService,
    /// forward the served ports on the home router
    RouterOn,
    /// remove the IPv6 addresses a dynamic DNS name still has although IPv6 is off
    ClearV6 {
        entry: String,
    },
    /// let Bastion decide whether to publish IPv6
    V6Auto {
        entry: String,
    },
    /// stop all background processes but one
    OneDaemon,
    /// a backup every night, and one now
    BackupOn,
}

impl Fix {
    /// What pressing Enter will do.
    pub fn label(&self) -> String {
        match self {
            Self::UseCert { site, cert } => format!("turn on HTTPS for {site} with '{cert}'"),
            Self::FrontOff => "turn 'In front' off".into(),
            Self::AddDomain { cert, domain } => format!("add {domain} to certificate '{cert}'"),
            Self::RealCa { cert } => format!("get '{cert}' from the real Let's Encrypt"),
            Self::WildcardHost { .. } => "let Bastion add the wildcard record".into(),
            Self::RemovePort { name } => format!("remove the '{name}' row"),
            Self::LocalTargets => "change them to 127.0.0.1".into(),
            Self::StartDaemon => "start the background process".into(),
            Self::RouterOn => "let Bastion open them on the router (UPnP)".into(),
            Self::V6Auto { .. } => "let Bastion decide: IPv6 only when visitors can use it".into(),
            Self::OneDaemon => "keep only one".into(),
            Self::BackupOn => "back up every night, starting now".into(),
            Self::ClearV6 { .. } => "remove the old IPv6 address".into(),
            Self::InstallService => "start Bastion at every boot (asks for sudo once)".into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Issue {
    pub text: String,
    pub fix: Option<Fix>,
}

fn issue(text: impl Into<String>, fix: Option<Fix>) -> Issue {
    Issue {
        text: text.into(),
        fix,
    }
}

fn split(target: &str) -> Option<(&str, u16)> {
    let (h, p) = target.trim().rsplit_once(':')?;
    Some((h.trim_matches(['[', ']']), p.parse().ok()?))
}

fn interface_addresses() -> Vec<IpAddr> {
    crate::netinfo::interfaces()
        .iter()
        .flat_map(|i| &i.addrs)
        .filter_map(|a| a.split('/').next()?.parse().ok())
        .collect()
}

/// Is this address this machine? (by number or `localhost`)
fn is_local(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let Ok(ip) = host.parse::<IpAddr>() else {
        return false;
    };
    ip.is_loopback() || ip.is_unspecified() || interface_addresses().contains(&ip)
}

/// A target that only means "listen everywhere" is not somewhere to connect to.
pub fn local_target(target: &str) -> String {
    let t = target.trim();
    if let Some(p) = t.strip_prefix("0.0.0.0:") {
        format!("127.0.0.1:{p}")
    } else if let Some(p) = t.strip_prefix("[::]:") {
        format!("[::1]:{p}")
    } else {
        t.to_string()
    }
}

/// A port row that sends a port to itself can only collide with the program already there.
pub fn forwards_to_itself(public_port: u16, target: &str) -> bool {
    split(target).is_some_and(|(h, p)| p == public_port && is_local(h))
}

/// Does a TCP connection to `host:port` work within a moment?
pub fn answers(target: &str) -> bool {
    let t = local_target(target);
    let Ok(addrs) = t.to_socket_addrs() else {
        return false;
    };
    addrs
        .into_iter()
        .any(|a| TcpStream::connect_timeout(&a, Duration::from_millis(400)).is_ok())
}

fn issued(h: &Home, c: &CertEntry) -> bool {
    acme::usable(h, c)
}

/// Targets on this machine that something is supposed to be listening on, with who sends there.
pub fn local_targets(h: &Home, cfg: &Config) -> Vec<(String, String)> {
    let plan = ports::plan(h, cfg);
    let mut v: Vec<(String, String)> = vec![];
    for a in cfg.proxy.apps.iter().chain(&plan.apps) {
        for u in &a.upstreams {
            v.push((a.server_name.clone(), u.location.clone()));
        }
    }
    for (e, verdict) in cfg.ports.iter().zip(&plan.verdicts) {
        // a UDP program cannot be probed
        if matches!(e.kind, Kind::Tcp | Kind::Both)
            && matches!(verdict, Verdict::Port(_) | Verdict::Shared)
        {
            v.push((e.name.clone(), e.target.clone()));
        }
    }
    v.retain(|(_, t)| split(t).is_some_and(|(host, _)| is_local(host)));
    v
}

/// Entries told to publish IPv6 although it is known that visitors cannot use it.
fn blocked_v6<'a>(h: &Home, cfg: &'a Config) -> Vec<&'a crate::ddns::Entry> {
    cfg.ddns
        .entries
        .iter()
        .filter(|e| {
            e.enabled
                && matches!(e.ipv6, V6Mode::Address | V6Mode::Prefix)
                && matches!(
                    crate::router::v6_verdict(h, cfg, e),
                    crate::router::V6Verdict::No(_)
                )
        })
        .collect()
}

/// From what was last seen; asks nobody.
fn router_issues(h: &Home, cfg: &Config) -> Vec<Issue> {
    let mut st = crate::router::load_state(h);
    if st.checked == 0 || cfg.router.auto == Some(false) {
        return vec![];
    }
    let keys: Vec<String> = crate::router::wanted(h, cfg)
        .iter()
        .filter(|w| w.on)
        .map(|w| w.key())
        .collect();
    st.rows.retain(|r| keys.contains(&r.key));
    if cfg.router.on() {
        return crate::router::problems(&st, true)
            .into_iter()
            .map(|p| issue(p, None))
            .collect();
    }
    let shut: Vec<&str> = st
        .rows
        .iter()
        .filter(|r| !r.ok)
        .map(|r| r.key.as_str())
        .collect();
    if !st.found || shut.is_empty() || st.unreachable().is_some() {
        return vec![];
    }
    vec![issue(
        format!(
            "your router ({}) lists no forward for {}, so visitors from the internet may not get in. Forwarded by hand already? Then say no: Ports tab, u, a",
            st.model,
            shut.join(", ")
        ),
        Some(Fix::RouterOn),
    )]
}

/// Everything that is set up in a way that cannot work (or will stop working).
pub fn warnings(h: &Home, cfg: &Config) -> Vec<Issue> {
    let mut out = vec![];
    let plan = ports::plan(h, cfg);
    let px = ports::effective_proxy(h, cfg);

    // port rows that cannot be applied, or are not open and why
    for (e, v) in cfg.ports.iter().zip(&plan.verdicts) {
        match v {
            Verdict::Bad(m) => {
                let fix = (!e.kind.by_name() && forwards_to_itself(e.public_port, &e.target)).then(
                    || Fix::RemovePort {
                        name: e.name.clone(),
                    },
                );
                out.push(issue(format!("{}: {m}", e.name), fix));
            }
            Verdict::Port(p) if ports::instance_status(h, *p) == Status::Stopped => {
                let why = ports::port_problem(*p, e.kind == Kind::Udp)
                    .unwrap_or_else(|| "not started yet (press r on the Ports tab)".into());
                out.push(issue(format!("{}: {why}", e.name), None));
            }
            _ => {}
        }
    }

    // certificates: the bare name, then staging
    let mut names: Vec<String> = px
        .apps
        .iter()
        .map(|a| a.server_name.to_lowercase())
        .collect();
    names.sort();
    names.dedup();
    for name in &names {
        if cfg.certs.iter().any(|c| c.enabled && c.covers(name)) {
            continue;
        }
        let wild = format!("*.{name}");
        let Some(c) = cfg
            .certs
            .iter()
            .find(|c| c.enabled && c.domains.iter().any(|d| d.eq_ignore_ascii_case(&wild)))
        else {
            continue;
        };
        let duck = cfg
            .dns_accounts
            .iter()
            .any(|a| a.name == c.account && matches!(a.kind, Provider::Duckdns { .. }));
        out.push(if duck {
            issue(
                format!("certificate '{}' covers {wild} but not {name}: DuckDNS cannot do both, so make a second certificate for {name}", c.name),
                None,
            )
        } else {
            issue(
                format!("certificate '{}' covers {wild} but not {name} (a wildcard leaves out the bare name)", c.name),
                Some(Fix::AddDomain {
                    cert: c.name.clone(),
                    domain: name.clone(),
                }),
            )
        });
    }
    for c in cfg.certs.iter().filter(|c| c.enabled) {
        if c.ca == "letsencrypt-staging" {
            out.push(issue(
                format!(
                    "certificate '{}' is from the test server: browsers will warn about it",
                    c.name
                ),
                Some(Fix::RealCa {
                    cert: c.name.clone(),
                }),
            ));
        }
    }

    // sites still on plain http although a certificate is waiting
    for a in cfg.proxy.apps.iter().filter(|a| a.tls == Tls::Off) {
        if let Some(c) = cfg
            .certs
            .iter()
            .find(|c| c.enabled && c.covers(&a.server_name) && issued(h, c))
        {
            out.push(issue(
                format!(
                    "{} is http only, although certificate '{}' covers it",
                    a.server_name, c.name
                ),
                Some(Fix::UseCert {
                    site: a.name.clone(),
                    cert: c.name.clone(),
                }),
            ));
        }
    }

    // sites whose certificate is switched off, with nothing to take over
    for (a, now) in cfg.proxy.apps.iter().zip(&px.apps) {
        if let Tls::Managed { cert } = &a.tls
            && now.tls == Tls::Off
        {
            out.push(issue(
                format!(
                    "{} is http only: its certificate '{cert}' is switched off and no other one covers it (Certs tab: Space switches it on)",
                    a.server_name
                ),
                None,
            ));
        }
    }

    if cfg.l4.front && px.apps.iter().all(|a| a.tls == Tls::Off) {
        let only_front = ports::effective_l4(h, cfg).routes.is_empty();
        out.push(issue(
            format!(
                "'In front' sends port {} to the HTTP proxy, but no site has HTTPS, so those connections are dropped",
                cfg.proxy.listen_port_tls
            ),
            only_front.then_some(Fix::FrontOff),
        ));
    }

    for e in cfg.ddns.entries.iter().filter(|e| e.enabled) {
        if e.host.starts_with("*.") {
            out.push(issue(
                format!("dynamic DNS '{}': a wildcard ({}) cannot be updated; the provider answers 'zone not found'", e.name, e.host),
                Some(Fix::WildcardHost {
                    entry: e.name.clone(),
                }),
            ));
        }
    }

    let seen = crate::ddns::load_state(h);
    for e in cfg.ddns.entries.iter().filter(|e| e.enabled) {
        if matches!(e.ipv6, V6Mode::Off | V6Mode::Auto)
            && let Some(s) = seen.get(&e.name).filter(|s| !s.stray.is_empty())
        {
            out.push(issue(
                format!(
                    "{} still has an IPv6 address ({}) although it should not: browsers try it first, so the site is slow or fails for visitors if it does not work",
                    e.host, s.stray
                ),
                Some(Fix::ClearV6 {
                    entry: e.name.clone(),
                }),
            ));
        }
    }

    for e in blocked_v6(h, cfg) {
        out.push(issue(
            format!(
                "{} publishes an IPv6 address, but the router blocks visitors on IPv6. Browsers try IPv6 first, so the site is slow or does not open for them",
                e.host
            ),
            Some(Fix::V6Auto {
                entry: e.name.clone(),
            }),
        ));
    }

    out.extend(
        crate::mailout::problems(h, cfg)
            .into_iter()
            .map(|p| issue(p, None)),
    );

    out.extend(
        crate::apps::problems(cfg)
            .into_iter()
            .map(|p| issue(p, None)),
    );
    out.extend(
        crate::plugins::problems(h, cfg)
            .into_iter()
            .map(|p| issue(p, None)),
    );
    out.extend(
        crate::homedns::problems(h, cfg)
            .into_iter()
            .map(|p| issue(p, None)),
    );
    out.extend(
        crate::backup::problems(h, cfg)
            .into_iter()
            .map(|p| issue(p, None)),
    );
    if cfg.backup.auto.is_none() && crate::backup::worth_it(h, cfg) {
        out.push(issue(
            "there are no backups: if this machine or its disk fails, your mail, files, repositories and app data are gone",
            Some(Fix::BackupOn),
        ));
    }

    out.extend(router_issues(h, cfg));

    let old: Vec<String> = crate::procs::windows(h)
        .into_iter()
        .filter(|w| w.outdated)
        .map(|w| w.pid.to_string())
        .collect();
    if !old.is_empty() {
        out.push(issue(
            format!(
                "still open from before an update: Bastion window with process number {}. Close it (and open it again if you need it)",
                old.join(", ")
            ),
            None,
        ));
    }
    let aside = crate::config::set_aside(h);
    if std::fs::metadata(&aside)
        .and_then(|m| m.modified())
        .is_ok_and(|t| t.elapsed().is_ok_and(|d| d.as_secs() < 86400))
    {
        out.push(issue(
            format!(
                "an older Bastion window wrote its outdated settings; yours were put back. What it wrote is in {} (delete that file to hide this)",
                aside.display()
            ),
            None,
        ));
    }
    if crate::daemon::all(h).len() > 1 {
        out.push(issue(
            "more than one background process is running; they get in each other's way",
            Some(Fix::OneDaemon),
        ));
    }

    let listen_everywhere = |t: &str| local_target(t) != t.trim();
    let zeros = cfg.ports.iter().any(|e| listen_everywhere(&e.target))
        || cfg
            .proxy
            .apps
            .iter()
            .flat_map(|a| &a.upstreams)
            .any(|u| listen_everywhere(&u.location))
        || cfg
            .l4
            .routes
            .iter()
            .flat_map(|r| &r.targets)
            .any(|t| listen_everywhere(t));
    if zeros {
        out.push(issue(
            "some targets say 0.0.0.0, which means 'listen everywhere'; to reach this machine use 127.0.0.1",
            Some(Fix::LocalTargets),
        ));
    }

    let own = crate::sites::upstream(cfg);
    for (who, target) in local_targets(h, cfg) {
        if target == own && crate::sites::has_sites(cfg) {
            // served by the background process; when that is stopped, the entry below says so
            if crate::daemon::status(h).is_some() && !answers(&target) {
                out.push(issue(
                    format!("{who}: nothing answers on {target}, where the background process serves it; see its log on the DDNS tab"),
                    None,
                ));
            }
        } else if !answers(&target) {
            out.push(issue(
                format!("{who}: nothing answers on {target}; is the app running?"),
                None,
            ));
        }
    }

    if crate::daemon::has_work(cfg) {
        if crate::daemon::status(h).is_none() {
            out.push(issue(
                if crate::sites::has_sites(cfg) {
                    "the background process is stopped, so your hosted sites are down and DNS and certificates are not kept up"
                } else {
                    "the background process is stopped, so DNS, certificates and router ports are not kept up"
                },
                Some(Fix::StartDaemon),
            ));
        } else if !crate::daemon::unit_enabled() {
            out.push(issue(
                "after a reboot nothing comes back by itself: not your sites, DNS updates, nor certificate renewals",
                crate::daemon::has_systemd().then_some(Fix::InstallService),
            ));
        }
    }

    out
}

/// Change the config as the fix says. The caller saves it, then calls [`after`].
pub fn apply(cfg: &mut Config, fix: &Fix) -> Result<()> {
    let cert = |cfg: &mut Config, name: &str| -> Result<usize> {
        cfg.certs
            .iter()
            .position(|c| c.name == name)
            .context("that certificate is gone")
    };
    match fix {
        Fix::UseCert { site, cert } => {
            let a = cfg
                .proxy
                .apps
                .iter_mut()
                .find(|a| &a.name == site)
                .context("that site is gone")?;
            a.tls = Tls::Managed { cert: cert.clone() };
        }
        Fix::FrontOff => cfg.l4.front = false,
        Fix::AddDomain { cert: c, domain } => {
            let i = cert(cfg, c)?;
            cfg.certs[i].domains.insert(0, domain.clone());
            cfg.certs[i].auto = false;
        }
        Fix::RealCa { cert: c } => {
            let i = cert(cfg, c)?;
            cfg.certs[i].ca = "letsencrypt".into();
        }
        Fix::WildcardHost { entry } => {
            let i = cfg
                .ddns
                .entries
                .iter()
                .position(|e| &e.name == entry)
                .context("that entry is gone")?;
            crate::ddns::plain_with_wildcard(cfg, i);
        }
        Fix::RemovePort { name } => cfg.ports.retain(|e| &e.name != name),
        Fix::LocalTargets => {
            for e in &mut cfg.ports {
                e.target = local_target(&e.target);
            }
            for u in cfg.proxy.apps.iter_mut().flat_map(|a| &mut a.upstreams) {
                u.location = local_target(&u.location);
            }
            for t in cfg.l4.routes.iter_mut().flat_map(|r| &mut r.targets) {
                *t = local_target(t);
            }
        }
        Fix::RouterOn => cfg.router.auto = Some(true),
        Fix::BackupOn => cfg.backup.auto = Some(true),
        Fix::StartDaemon | Fix::InstallService | Fix::ClearV6 { .. } | Fix::OneDaemon => {}
        Fix::V6Auto { entry } => {
            cfg.ddns
                .entries
                .iter_mut()
                .find(|e| &e.name == entry)
                .context("that entry is gone")?
                .ipv6 = V6Mode::Auto;
        }
    }
    Ok(())
}

/// The slow half of a fix (processes, proxies). Returns what to tell the user.
pub fn after(h: &Home, cfg: &Config, fix: &Fix) -> Result<String> {
    match fix {
        Fix::InstallService => {
            return crate::daemon::install_unit(h, true, crate::selfupdate::Priv::NoPrompt);
        }
        Fix::StartDaemon => {
            crate::daemon::start(h)?;
            return Ok("background process started".into());
        }
        Fix::BackupOn => {
            let m = crate::backup::run(h, cfg)?;
            crate::daemon::start(h)?;
            return Ok(m);
        }
        Fix::OneDaemon => {
            crate::daemon::stop(h)?;
            crate::daemon::start(h)?;
            return Ok("one background process is running".into());
        }
        Fix::V6Auto { entry } => {
            crate::ddns::run_due(h, cfg, true);
            let st = crate::ddns::load_state(h);
            let s = st.get(entry).cloned().unwrap_or_default();
            anyhow::ensure!(s.ok, "{}", s.message);
            return Ok(format!("done · IPv6 {}", s.v6_note));
        }
        Fix::ClearV6 { entry } => return crate::ddns::clear_v6(h, cfg, entry),
        Fix::RouterOn => {
            let st = crate::router::sync(h)?;
            crate::daemon::start(h)?;
            if let Some(p) = crate::router::problems(&st, true).into_iter().next() {
                anyhow::bail!("{p}");
            }
            return Ok(
                "done: the router forwards the ports here, and Bastion keeps it that way".into(),
            );
        }
        Fix::WildcardHost { .. } => {
            crate::ddns::run_due(h, cfg, true);
            let st = crate::ddns::load_state(h);
            let bad = |e: &&crate::ddns::Entry| {
                e.enabled && e.wildcard == Some(true) && !st.get(&e.name).is_some_and(|s| s.ok)
            };
            if let Some(e) = cfg.ddns.entries.iter().find(bad) {
                let why = st.get(&e.name).map(|s| s.message.clone());
                anyhow::bail!("{}: {}", e.host, why.unwrap_or_default());
            }
            if crate::daemon::has_work(cfg) {
                crate::daemon::start(h)?;
            }
            return Ok("done: the wildcard record is in place".into());
        }
        _ => {}
    }
    let (ok, lines) = ports::sync(h, cfg);
    // the manual proxies reload their files by themselves, but someone has to write them
    for s in [Service::Rpxy, Service::RpxyL4] {
        if matches!(s.status(h), Status::Running(_)) && s.nothing_to_serve(h, cfg).is_none() {
            s.reload(h, cfg)?;
        }
    }
    if crate::daemon::has_work(cfg) {
        crate::daemon::start(h)?;
    }
    if !ok {
        anyhow::bail!("{}", lines.join(" · "));
    }
    Ok(format!("done: {}", fix.label()))
}

fn resolve(host: &str) -> Vec<IpAddr> {
    let mut v: Vec<IpAddr> = (host, 0)
        .to_socket_addrs()
        .map(|a| a.map(|a| a.ip()).collect())
        .unwrap_or_default();
    v.sort();
    v.dedup();
    v
}

/// Every address this machine is reachable at, as far as it can tell.
fn my_addresses(cfg: &Config) -> Vec<IpAddr> {
    let mut v = interface_addresses();
    // behind a home router the public IPv4 address is on no interface
    if let Ok(r) = crate::http::get(&cfg.ddns.ip_lookup_url, &[], &["-4", "--max-time", "8"])
        && let Ok(ip) = r.body.trim().parse()
    {
        v.push(ip);
    }
    v
}

fn join(v: &[IpAddr]) -> String {
    v.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Follow every website and open port, one link at a time. `false` = something is broken.
pub fn doctor(h: &Home, cfg: &Config) -> (bool, Vec<String>) {
    let mut out = vec![];
    let mut fine = true;
    let px = ports::effective_proxy(h, cfg);
    let mine = if px.apps.is_empty() {
        vec![]
    } else {
        my_addresses(cfg)
    };
    for a in &px.apps {
        let host = a.server_name.to_lowercase();
        let https = a.tls != Tls::Off;
        out.push(format!("{}://{host}", if https { "https" } else { "http" }));
        let chain = (|| -> Result<(), String> {
            let ips = resolve(&host);
            if ips.is_empty() {
                return Err(
                    "the name does not resolve: there is no DNS record for it (yet)".into(),
                );
            }
            out.push(format!("  ✓ name resolves to {}", join(&ips)));
            if !ips.iter().any(|i| mine.contains(i)) {
                return Err(format!(
                    "that is not this machine ({}): check dynamic DNS",
                    join(&mine)
                ));
            }
            let port = if https {
                cfg.proxy.listen_port_tls
            } else {
                cfg.proxy.listen_port
            };
            if let Some(i) = ips.iter().find(|i| i.is_ipv6() && !mine.contains(i)) {
                return Err(format!(
                    "its IPv6 address {i} is not this machine. Browsers try IPv6 first, so visitors wait or see an error: remove it at the DNS provider (Zones tab), or set the entry's IPv6 on the DDNS tab"
                ));
            }
            out.push("  ✓ that is this machine".into());
            if ips.iter().any(|i| i.is_ipv6()) {
                let st = crate::router::load_state(h);
                let open = st.v6 == crate::router::V6::Open
                    || st.holes.iter().any(|x| x.port == port && !x.udp);
                if open {
                    out.push("  ✓ the router lets visitors in over IPv6".into());
                } else if matches!(
                    st.v6,
                    crate::router::V6::Manual | crate::router::V6::Upnp | crate::router::V6::Pcp
                ) {
                    fine = false;
                    out.push("  ✗ it also has an IPv6 address, but the router blocks visitors on IPv6. Browsers try IPv6 first, so".into());
                    out.push("    the site is slow or does not open for them: set IPv6 to auto (DDNS tab, e)".into());
                } else {
                    out.push("  ! it also has an IPv6 address. Home routers normally block visitors on IPv6, and browsers try it".into());
                    out.push("    first: if the site is slow or fails on mobile data, set IPv6 to auto (DDNS tab, e)".into());
                }
            }
            if !answers(&format!("127.0.0.1:{port}")) {
                return Err(format!(
                    "nothing is listening on port {port}: start the proxy"
                ));
            }
            out.push(format!("  ✓ port {port} is listening"));
            match &a.tls {
                Tls::Off => out.push("  – no certificate: plain http only".into()),
                Tls::Managed { cert } => {
                    let c = cfg
                        .certs
                        .iter()
                        .find(|c| &c.name == cert)
                        .ok_or_else(|| format!("certificate '{cert}' does not exist"))?;
                    if !c.covers(&host) {
                        return Err(format!("certificate '{cert}' does not cover {host}"));
                    }
                    if !issued(h, c) {
                        let why = acme::meta(h, c).map(|m| m.message).unwrap_or_default();
                        return Err(format!(
                            "certificate '{cert}' has not been issued yet {why}"
                        ));
                    }
                    if c.ca == "letsencrypt-staging" {
                        return Err(format!(
                            "certificate '{cert}' is a test certificate: browsers reject it"
                        ));
                    }
                    out.push("  ✓ certificate covers the name".into());
                }
                Tls::Acme | Tls::Files { .. } => {}
            }
            for u in &a.upstreams {
                if !answers(&u.location) {
                    return Err(format!("the app does not answer on {}", u.location));
                }
                out.push(format!("  ✓ app answers on {}", u.location));
            }
            let scheme = if https { "https" } else { "http" };
            let pin = format!("{host}:{port}:127.0.0.1");
            let r = crate::http::get(
                &format!("{scheme}://{host}:{port}/"),
                &[],
                &["--resolve", &pin, "--max-time", "10"],
            )
            .map_err(|e| format!("the proxy did not serve the page: {e:#}"))?;
            if r.status >= 500 {
                return Err(format!("the proxy answered with error {}", r.status));
            }
            out.push(format!("  ✓ the proxy serves it (HTTP {})", r.status));
            Ok(())
        })();
        if let Err(why) = chain {
            fine = false;
            out.push(format!("  ✗ {why}"));
        }
        out.push(String::new());
    }
    // a browser may ask for one site over the connection it opened for another
    let tls: Vec<&str> = px
        .apps
        .iter()
        .filter(|a| a.tls != Tls::Off)
        .map(|a| a.server_name.as_str())
        .collect();
    if let [first, second, ..] = tls[..] {
        let port = cfg.proxy.listen_port_tls;
        let r = crate::http::get(
            &format!("https://{first}:{port}/"),
            &[("Host", second)],
            &[
                "--resolve",
                &format!("{first}:{port}:127.0.0.1"),
                "--max-time",
                "10",
            ],
        );
        match r {
            Ok(r) if r.status == 421 => {
                fine = false;
                out.push(format!("  ✗ the proxy refuses {second} on a connection opened for {first} (error 421), which browsers do try"));
                out.push(
                    if cfg.proxy.shared_connections {
                        "    press r on the Ports tab to renew the proxy's settings"
                    } else {
                        "    switch 'Shared conn.' on: HTTP proxy tab, p"
                    }
                    .into(),
                );
                out.push(String::new());
            }
            Ok(_) => {
                out.push("  ✓ browsers may use one connection for several of your sites".into());
                out.push(String::new());
            }
            // the sites' own checks above say what is wrong
            Err(_) => {}
        }
    }
    let plan = ports::plan(h, cfg);
    for (e, v) in cfg.ports.iter().zip(&plan.verdicts) {
        let problem = match v {
            Verdict::Web { .. } | Verdict::Disabled => continue,
            Verdict::Bad(m) => Some(m.clone()),
            Verdict::Port(p) if ports::instance_status(h, *p) == Status::Stopped => Some(
                ports::port_problem(*p, e.kind == Kind::Udp)
                    .unwrap_or_else(|| "not open: press r on the Ports tab".into()),
            ),
            Verdict::Shared if Service::RpxyL4.status(h) == Status::Stopped => {
                Some("the L4 proxy is stopped".into())
            }
            _ => (e.kind != Kind::Udp && !answers(&e.target))
                .then(|| format!("open, but nothing answers on {}", e.target)),
        };
        out.push(format!("port row '{}' → {}", e.name, e.target));
        match problem {
            Some(m) => {
                fine = false;
                out.push(format!("  ✗ {m}"));
            }
            None => out.push("  ✓ open, and the target answers".into()),
        }
        out.push(String::new());
    }
    if crate::router::wanted(h, cfg).iter().any(|w| w.on) {
        match crate::router::look(h) {
            Ok(st) if st.found => {
                out.push(format!(
                    "router: {} (internet address {})",
                    st.model, st.external
                ));
                for r in &st.rows {
                    if r.ok {
                        out.push(format!("  ✓ port {}: {}", r.key, r.text));
                    } else if cfg.router.on() {
                        fine = false;
                        out.push(format!("  ✗ port {}: {}", r.key, r.text));
                    } else {
                        out.push(format!(
                            "  – port {}: {} over UPnP (Bastion can do it: Ports tab, u)",
                            r.key, r.text
                        ));
                    }
                }
                if let Some(m) = st.unreachable() {
                    fine = false;
                    out.push(format!("  ✗ {m}"));
                }
                let note = crate::router::v6_note(&st);
                if !note.is_empty() {
                    out.push(format!("  – {note}"));
                }
            }
            Ok(st) => out.push(format!("router: {}", st.message)),
            Err(e) => out.push(format!("router: {e:#}")),
        }
        out.push(String::new());
    }
    for i in warnings(h, cfg) {
        fine = false;
        out.push(format!("! {}", i.text));
    }
    if out.is_empty() {
        out.push("nothing to check yet: add a website or port on the Ports tab".into());
    } else {
        out.push(String::new());
        out.push(
            "These checks run on the server itself. They cannot prove the internet can reach it:"
                .into(),
        );
        out.push(
            "try from a phone on mobile data (router port forwarding and CG-NAT only show there)."
                .into(),
        );
    }
    (fine, out)
}
