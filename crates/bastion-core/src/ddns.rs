//! Dynamic DNS: keep hostnames pointed at this machine, even behind a changing home connection.

use crate::{
    config::Config,
    dnsprov::{Provider, Update},
    http, netinfo,
    paths::Home,
};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum V6Mode {
    #[default]
    Off,
    /// publish this machine's own IPv6 address (AAAA)
    Address,
    /// publish only the /64 prefix and let the provider add the host part (dynv6 host IDs)
    Prefix,
}

impl V6Mode {
    pub const ALL: [&'static str; 3] = ["off", "address", "prefix"];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Address => "address",
            Self::Prefix => "prefix",
        }
    }
    pub fn parse(s: &str) -> Self {
        match s {
            "address" => Self::Address,
            "prefix" => Self::Prefix,
            _ => Self::Off,
        }
    }
}

fn yes() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Entry {
    pub name: String,
    /// The hostname or zone, e.g. `myhome.dynv6.net`
    pub host: String,
    /// Name of a DNS account
    pub account: String,
    #[serde(default)]
    pub ipv4: bool,
    #[serde(default)]
    pub ipv6: V6Mode,
    /// Interface to read the IPv6 address from; empty = the first public one found
    #[serde(default)]
    pub iface: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Also keep a wildcard record, `*.host`, so every name under it leads here.
    /// Unset = Bastion decides: yes for the dynv6 zones it looks after by itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wildcard: Option<bool>,
    /// created for a Ports entry; removed with it
    #[serde(default)]
    pub auto: bool,
    /// label that ties things together, see `groups`
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub group: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DdnsConfig {
    pub interval_secs: u64,
    /// Used for providers that cannot detect the IPv4 address themselves
    pub ip_lookup_url: String,
    #[serde(default)]
    pub entries: Vec<Entry>,
}

impl Default for DdnsConfig {
    fn default() -> Self {
        Self {
            interval_secs: 300,
            ip_lookup_url: "https://api.ipify.org".into(),
            entries: vec![],
        }
    }
}

impl Entry {
    pub fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() || self.host.trim().is_empty() {
            bail!("name and host are required");
        }
        if self.host.contains(char::is_whitespace) || self.host.contains('/') {
            bail!("host must be a plain name like myhome.dynv6.net");
        }
        if self.host.contains('*') {
            bail!(
                "use the plain name (example.org) and turn Wildcard on; press ! to have it changed"
            );
        }
        if !self.ipv4 && self.ipv6 == V6Mode::Off {
            bail!("pick something to publish: IPv4 and/or IPv6");
        }
        Ok(())
    }

    pub fn wants_wildcard(&self, p: &Provider) -> bool {
        match p {
            Provider::Dynv6 { .. } => self.wildcard.unwrap_or(self.auto),
            Provider::Cloudflare { .. } => self.wildcard.unwrap_or(false),
            // DuckDNS answers for every name below yours anyway; the others cannot be asked
            _ => false,
        }
    }
}

/// Turn entry `i`, which says `*.name`, into what was meant: `name` with a wildcard. When `name` is
/// already kept up to date by another entry, that one gets the wildcard and `i` goes away.
/// Returns where the entry is now.
pub fn plain_with_wildcard(cfg: &mut Config, i: usize) -> usize {
    let v = &mut cfg.ddns.entries;
    let plain = v[i].host.trim_start_matches("*.").to_string();
    let at = match (0..v.len()).find(|j| *j != i && v[*j].host.eq_ignore_ascii_case(&plain)) {
        Some(j) => {
            v.remove(i);
            if j > i { j - 1 } else { j }
        }
        None => i,
    };
    v[at].host = plain;
    v[at].wildcard = Some(true);
    v[at].auto = false;
    at
}

/// Providers have been seen losing records, so look every now and then and put them back.
const NAMES_SECS: u64 = 900;

/// The records beside the address itself: the wildcard and the automatic sites' names.
fn keep_names(cfg: &Config, e: &Entry, p: &Provider) -> Result<Vec<String>> {
    match p {
        Provider::Dynv6 { .. } => {
            let mut names = crate::auto::wanted(cfg);
            names.retain(|n| n.ends_with(&format!(".{}", e.host)));
            if e.wants_wildcard(p) {
                names.push(format!("*.{}", e.host));
            }
            if names.is_empty() {
                return Ok(vec![]);
            }
            crate::records::ensure_names(p, &e.host, &names)
        }
        Provider::Cloudflare { token } if e.wants_wildcard(p) => {
            Ok(if crate::dnsprov::cf_wildcard(token, &e.host)? {
                vec![format!("*.{}", e.host)]
            } else {
                vec![]
            })
        }
        _ => Ok(vec![]),
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct EntryState {
    pub ok: bool,
    /// unix seconds of the last attempt
    pub tried: u64,
    pub message: String,
    #[serde(default)]
    pub ipv4: String,
    #[serde(default)]
    pub ipv6: String,
    #[serde(default)]
    pub prefix: String,
    /// What the update was made of (host, account, token, mode), so editing an entry forces a resend.
    #[serde(default)]
    pub fingerprint: String,
    /// What was actually sent last, for display.
    #[serde(default)]
    pub sent: String,
    /// When the wildcard and the other names were last seen to be there (unix seconds)
    #[serde(default)]
    pub names_at: u64,
}

pub type State = BTreeMap<String, EntryState>;

fn state_path(h: &Home) -> std::path::PathBuf {
    h.run_dir().join("ddns-state.json")
}

pub fn load_state(h: &Home) -> State {
    std::fs::read_to_string(state_path(h))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_state(h: &Home, s: &State) {
    let _ = std::fs::write(
        state_path(h),
        serde_json::to_string_pretty(s).unwrap_or_default(),
    );
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn lookup_v4(url: &str) -> Result<String> {
    let r = http::get(url, &[], &["-4"])?;
    let ip = r.body.trim().to_string();
    if !r.ok() || ip.parse::<std::net::Ipv4Addr>().is_err() {
        bail!("could not learn the public IPv4 address from {url}");
    }
    Ok(ip)
}

/// Update one entry if needed (or always with `force`). Never panics; the outcome is in the state.
pub fn run_entry(h: &Home, cfg: &Config, e: &Entry, force: bool, state: &mut State) -> EntryState {
    let prev = state.get(&e.name).cloned().unwrap_or_default();
    let outcome = (|| -> Result<Option<EntryState>> {
        e.validate()?;
        let acct = cfg
            .dns_accounts
            .iter()
            .find(|a| a.name == e.account)
            .with_context(|| format!("no DNS account called '{}'", e.account))?;
        let mut u = Update {
            host: e.host.clone(),
            ..Default::default()
        };
        let mut next = EntryState {
            tried: now(),
            ..Default::default()
        };
        if e.ipv4 {
            if acct.kind.detects_ipv4() {
                u.ipv4 = Some("auto".into());
                next.ipv4 = "auto".into();
            } else {
                let ip = lookup_v4(&cfg.ddns.ip_lookup_url)?;
                next.ipv4 = ip.clone();
                u.ipv4 = Some(ip);
            }
        }
        if e.ipv6 != V6Mode::Off {
            let iface = (!e.iface.is_empty()).then_some(e.iface.as_str());
            let Some((ip, plen, _)) = netinfo::global_ipv6(iface) else {
                bail!(
                    "no public IPv6 address found (interface: {})",
                    iface.unwrap_or("any")
                );
            };
            match e.ipv6 {
                V6Mode::Address => {
                    next.ipv6 = ip.to_string();
                    u.ipv6 = Some(ip.to_string());
                }
                V6Mode::Prefix => {
                    if !acct.kind.can_set_prefix() {
                        bail!("{} cannot take a prefix; use 'address'", acct.kind.kind());
                    }
                    next.prefix = netinfo::network_of(ip, plen);
                    u.ipv6_prefix = Some(next.prefix.clone());
                }
                V6Mode::Off => {}
            }
        }
        {
            use sha2::{Digest, Sha256};
            let raw = format!(
                "{}|{}|{}|{:?}|{}",
                e.host,
                e.account,
                acct.kind.secret(),
                e.ipv6,
                e.iface
            );
            let raw = if e.wants_wildcard(&acct.kind) {
                raw + "|*"
            } else {
                raw
            };
            next.fingerprint = format!("{:x}", Sha256::digest(raw.as_bytes()))[..16].to_string();
        }
        next.sent = [
            u.ipv4.as_ref().map(|v| format!("IPv4 {v}")),
            u.ipv6.as_ref().map(|v| format!("IPv6 {v}")),
            u.ipv6_prefix.as_ref().map(|v| format!("prefix {v}")),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" · ");
        let same = prev.ok
            && prev.fingerprint == next.fingerprint
            && prev.ipv4 == next.ipv4
            && prev.ipv6 == next.ipv6
            && prev.prefix == next.prefix;
        // "auto" is sent every time (the provider answers "unchanged"): it is the only way to learn the address
        let look = force || !same || now().saturating_sub(prev.names_at) >= NAMES_SECS;
        let send = force || !same || next.ipv4 == "auto";
        if !send && !look {
            return Ok(None);
        }
        next.message = if send {
            acct.kind.update(&u)?
        } else {
            prev.message.clone()
        };
        next.ok = true;
        next.names_at = prev.names_at;
        if look {
            match keep_names(cfg, e, &acct.kind) {
                Ok(added) => {
                    next.names_at = now();
                    if !added.is_empty() {
                        next.message = format!("{} · added {}", next.message, added.join(", "));
                    }
                }
                Err(err) => {
                    next.ok = false;
                    next.names_at = 0;
                    next.message = format!(
                        "address sent ({}), but the names under it could not be checked: {err:#}",
                        next.message
                    );
                }
            }
        }
        Ok(Some(next))
    })();
    match outcome {
        Ok(Some(s)) => {
            state.insert(e.name.clone(), s.clone());
            save_state(h, state);
            s
        }
        Ok(None) => prev,
        Err(err) => {
            let s = EntryState {
                ok: false,
                tried: now(),
                message: format!("{err:#}"),
                ipv4: prev.ipv4.clone(),
                ipv6: prev.ipv6.clone(),
                prefix: prev.prefix.clone(),
                fingerprint: prev.fingerprint.clone(),
                sent: prev.sent.clone(),
                names_at: prev.names_at,
            };
            state.insert(e.name.clone(), s.clone());
            save_state(h, state);
            s
        }
    }
}

/// Run every enabled entry that is due. Returns how many were attempted.
pub fn run_due(h: &Home, cfg: &Config, force: bool) -> usize {
    let mut state = load_state(h);
    let mut n = 0;
    for e in cfg.ddns.entries.iter().filter(|e| e.enabled) {
        let due = force
            || state.get(&e.name).is_none_or(|s| {
                let wait = if s.ok {
                    cfg.ddns.interval_secs
                } else {
                    60.min(cfg.ddns.interval_secs)
                };
                now().saturating_sub(s.tried) >= wait
            });
        if due {
            run_entry(h, cfg, e, force, &mut state);
            n += 1;
        }
    }
    n
}

pub fn provider_of<'a>(cfg: &'a Config, e: &Entry) -> Option<&'a Provider> {
    cfg.dns_accounts
        .iter()
        .find(|a| a.name == e.account)
        .map(|a| &a.kind)
}
