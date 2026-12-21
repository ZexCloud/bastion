//! "Just make it work" for web entries on the Ports tab: find which DNS account owns the name, point
//! the name at this machine (and keep it there), and get a certificate for it. Everything it creates
//! is an ordinary dynamic-DNS entry or certificate marked `auto`, so the manual tabs show it.

use crate::{
    acme::{self, CertEntry},
    config::Config,
    ddns::{self, Entry, V6Mode},
    dnsprov::{self, Account, Provider},
    paths::Home,
    ports::Expose,
    records::{self, Rec},
    service::{Service, Status},
};
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// What was worked out for one hostname, kept for the status line.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Found {
    #[serde(default)]
    pub account: String,
    /// the name dynamic DNS keeps up to date (the zone itself for dynv6 subdomains)
    #[serde(default)]
    pub ddns_host: String,
    /// why it could not be set up
    #[serde(default)]
    pub error: String,
}

type Cache = BTreeMap<String, Found>;

/// Additions and removals to apply to the config. Kept separate so a background thread can work
/// them out while the dashboard keeps owning the config.
#[derive(Clone, Debug, Default)]
pub struct Changes {
    pub add_ddns: Vec<Entry>,
    pub add_certs: Vec<CertEntry>,
    pub drop_ddns: Vec<String>,
    pub drop_certs: Vec<String>,
}

impl Changes {
    pub fn is_empty(&self) -> bool {
        self.add_ddns.is_empty()
            && self.add_certs.is_empty()
            && self.drop_ddns.is_empty()
            && self.drop_certs.is_empty()
    }
    pub fn apply(&self, cfg: &mut Config) {
        cfg.ddns
            .entries
            .retain(|e| !(e.auto && self.drop_ddns.contains(&e.name)));
        cfg.certs
            .retain(|c| !(c.auto && self.drop_certs.contains(&c.name)));
        for e in &self.add_ddns {
            if !cfg.ddns.entries.iter().any(|x| x.host == e.host) {
                cfg.ddns.entries.push(e.clone());
            }
        }
        for c in &self.add_certs {
            if !cfg.certs.iter().any(|x| x.name == c.name) {
                cfg.certs.push(c.clone());
            }
        }
    }
}

fn cache_path(h: &Home) -> std::path::PathBuf {
    h.run_dir().join("auto.json")
}

pub fn load(h: &Home) -> Cache {
    std::fs::read_to_string(cache_path(h))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn slug(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect()
}

/// `name` is the zone itself or below it.
fn under(name: &str, zone: &str) -> bool {
    name == zone || name.ends_with(&format!(".{zone}"))
}

/// Which account controls `host`, and which name should dynamic DNS maintain for it?
pub fn find_account<'a>(accounts: &'a [Account], host: &str) -> Result<(&'a Account, String)> {
    let mut trouble = vec![];
    // providers that can tell us what they control
    for a in accounts {
        match &a.kind {
            Provider::Dynv6 { .. } => match records::zones(&a.kind) {
                Ok(z) => {
                    if let Some(z) = z
                        .iter()
                        .filter(|z| under(host, &z.name))
                        .max_by_key(|z| z.name.len())
                    {
                        return Ok((a, z.name.clone()));
                    }
                }
                Err(e) => trouble.push(format!("{}: {e:#}", a.name)),
            },
            Provider::Cloudflare { token } => match dnsprov::cf_zone(token, host) {
                Ok(_) => return Ok((a, host.to_string())),
                Err(e) => trouble.push(format!("{}: {e:#}", a.name)),
            },
            Provider::Duckdns { .. } => {
                if let Some(rest) = host.strip_suffix(".duckdns.org") {
                    let own = rest.rsplit('.').next().unwrap_or(rest);
                    return Ok((a, format!("{own}.duckdns.org")));
                }
            }
            _ => {}
        }
    }
    // a custom URL or script cannot be asked; with exactly one, that is the one meant
    let custom: Vec<&Account> = accounts
        .iter()
        .filter(|a| matches!(a.kind, Provider::Url { .. } | Provider::Command { .. }))
        .collect();
    if let [a] = custom[..] {
        return Ok((a, host.to_string()));
    }
    if accounts.is_empty() {
        bail!("no DNS account yet: press D to connect one");
    }
    if trouble.is_empty() {
        bail!("none of your DNS accounts controls {host}");
    }
    bail!("could not check your DNS accounts ({})", trouble.join("; "))
}

/// For a dynv6 subdomain: a CNAME to the zone, so it follows the zone's address. Existing
/// address records of that name are left exactly as they are.
fn ensure_name(a: &Account, host: &str, zone: &str) -> Result<()> {
    if host == zone || !matches!(a.kind, Provider::Dynv6 { .. }) {
        return Ok(());
    }
    let Some(z) = records::zones(&a.kind)?
        .into_iter()
        .find(|z| z.name == zone)
    else {
        return Ok(());
    };
    let rel = host.trim_end_matches(&format!(".{zone}")).to_string();
    let exists = records::records(&a.kind, z.id)?.iter().any(|r| {
        r.name.eq_ignore_ascii_case(&rel) && matches!(r.typ.as_str(), "A" | "AAAA" | "CNAME")
    });
    if !exists {
        let rec = Rec {
            typ: "CNAME".into(),
            name: rel,
            data: format!("{zone}."),
            ..Default::default()
        };
        records::add(&a.kind, z.id, &rec)?;
    }
    Ok(())
}

/// Names Bastion looks after by itself: address, certificate and all.
pub fn wanted(cfg: &Config) -> Vec<String> {
    cfg.ports
        .iter()
        .filter(|e| e.active() && e.auto && e.kind.by_name())
        .map(|e| e.hostname.trim().to_lowercase())
        .filter(|h| h.contains('.'))
        .collect()
}

/// Work out (and, at the provider, do) what the automatic web entries need.
pub fn provision(h: &Home, cfg: &Config) -> Changes {
    let mut ch = Changes::default();
    let hosts = wanted(cfg);
    let mut cache = load(h);
    cache.retain(|k, _| hosts.contains(k));
    let v6 = crate::netinfo::global_ipv6(None).is_some();
    let mut all_found = true;
    for host in &hosts {
        let mut f = Found::default();
        match find_account(&cfg.dns_accounts, host) {
            Ok((a, ddns_host)) => {
                f.account = a.name.clone();
                f.ddns_host = ddns_host.clone();
                if let Err(e) = ensure_name(a, host, &ddns_host) {
                    f.error = format!("could not create the DNS name: {e:#}");
                }
                let have = cfg.ddns.entries.iter().any(|e| e.host == ddns_host)
                    || ch.add_ddns.iter().any(|e| e.host == ddns_host);
                if !have {
                    ch.add_ddns.push(Entry {
                        name: format!("auto-{}", slug(&ddns_host)),
                        host: ddns_host,
                        account: a.name.clone(),
                        ipv4: true,
                        ipv6: if v6 { V6Mode::Address } else { V6Mode::Off },
                        iface: String::new(),
                        enabled: true,
                        auto: true,
                        group: String::new(),
                    });
                }
                if !cfg.certs.iter().any(|c| c.enabled && c.covers(host)) {
                    // a certificate that is switched off keeps its name and its files
                    let base = slug(host);
                    let mut name = base.clone();
                    let mut n = 2;
                    while cfg.certs.iter().any(|c| c.name == name) {
                        name = format!("{base}-{n}");
                        n += 1;
                    }
                    ch.add_certs.push(CertEntry {
                        name,
                        domains: vec![host.clone()],
                        ca: "letsencrypt".into(),
                        directory: String::new(),
                        ca_file: String::new(),
                        eab_kid: String::new(),
                        eab_hmac_key: String::new(),
                        email: cfg.proxy.acme_email.clone(),
                        account: a.name.clone(),
                        propagation_secs: 30,
                        enabled: true,
                        auto: true,
                        group: String::new(),
                    });
                }
            }
            Err(e) => {
                all_found = false;
                f.error = format!("{e:#}");
            }
        }
        cache.insert(host.clone(), f);
    }
    // drop what we made for entries that are gone
    ch.drop_certs = cfg
        .certs
        .iter()
        .filter(|c| c.auto && !c.domains.iter().any(|d| hosts.contains(d)))
        .map(|c| c.name.clone())
        .collect();
    // (not while a lookup failed: we might not know which entry an address belongs to)
    if all_found {
        ch.drop_ddns = cfg
            .ddns
            .entries
            .iter()
            .filter(|e| e.auto && !cache.values().any(|f| f.ddns_host == e.host))
            .map(|e| e.name.clone())
            .collect();
    }
    let _ = h.ensure();
    let _ = std::fs::write(
        cache_path(h),
        serde_json::to_string_pretty(&cache).unwrap_or_default(),
    );
    ch
}

/// One plain-language line for an automatic web entry. `bool` = everything is fine.
pub fn status(h: &Home, cfg: &Config, e: &Expose) -> (bool, String) {
    let host = e.hostname.trim().to_lowercase();
    let cache = load(h);
    let Some(f) = cache.get(&host) else {
        return (false, "not set up yet: press r".into());
    };
    if !f.error.is_empty() {
        return (false, f.error.clone());
    }
    let dns_state = ddns::load_state(h);
    let dns = cfg
        .ddns
        .entries
        .iter()
        .find(|d| d.host == f.ddns_host)
        .and_then(|d| dns_state.get(&d.name).cloned());
    let dns_txt = match &dns {
        Some(s) if s.ok => "DNS ✓".to_string(),
        Some(s) => return (false, format!("DNS ✗ {}", s.message)),
        None => "DNS …".to_string(),
    };
    let cert = acme::best(h, cfg, &host)
        .or_else(|| cfg.certs.iter().find(|c| c.enabled && c.covers(&host)));
    let cert_txt = match cert.and_then(|c| acme::meta(h, c)) {
        Some(m) if m.ok => format!(
            "certificate ✓ {} days",
            m.not_after.saturating_sub(ddns::now()) / 86400
        ),
        Some(m) if !m.message.is_empty() => {
            return (
                false,
                format!(
                    "{dns_txt} · certificate ✗ {}",
                    m.message.lines().next().unwrap_or("")
                ),
            );
        }
        _ => "certificate: requesting (about a minute)".to_string(),
    };
    let up = matches!(Service::Rpxy.status(h), Status::Running(_));
    let https = cert_txt.starts_with("certificate ✓");
    if !up && crate::ports::port_denied(cfg.proxy.listen_port) {
        return (
            false,
            format!(
                "not allowed to use port {}: press F to fix",
                cfg.proxy.listen_port
            ),
        );
    }
    let tail = match (up, https) {
        (false, _) => " · proxy not running: press r",
        (true, true) => " · HTTPS ✓",
        (true, false) => " · http for now",
    };
    let waiting_daemon = crate::daemon::status(h).is_none();
    let daemon = if waiting_daemon {
        " · background process stopped: press r"
    } else {
        ""
    };
    (
        up && https && dns.is_some_and(|s| s.ok) && !waiting_daemon,
        format!("{dns_txt} · {cert_txt}{tail}{daemon}"),
    )
}
