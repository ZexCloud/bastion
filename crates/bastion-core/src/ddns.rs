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
    /// publish it only when visitors can get in over IPv6 (see `router::v6_verdict`)
    Auto,
    /// publish this machine's own IPv6 address (AAAA), whatever the router does
    Address,
    /// publish only the /64 prefix and let the provider add the host part (dynv6 host IDs)
    Prefix,
}

impl V6Mode {
    pub const ALL: [&'static str; 4] = ["auto", "off", "address", "prefix"];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Auto => "auto",
            Self::Address => "address",
            Self::Prefix => "prefix",
        }
    }
    pub fn parse(s: &str) -> Self {
        match s {
            "auto" => Self::Auto,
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

/// Is this published address (or network) one this machine has, or one we sent before?
fn ours_v6(data: &str, prev: &EntryState, local: &[std::net::Ipv6Addr]) -> bool {
    let (ip, len) = data.split_once('/').unwrap_or((data, "128"));
    let (Ok(ip), Ok(len)) = (ip.parse::<std::net::Ipv6Addr>(), len.parse::<u8>()) else {
        return false;
    };
    let net = netinfo::network_of(ip, len);
    data == prev.ipv6
        || data == prev.prefix
        || local.iter().any(|l| netinfo::network_of(*l, len) == net)
}

/// IPv6 is off for this entry, but the zone may still publish an old address, and visitors' browsers
/// try that first. Takes away what is ours when `remove` is set, everything with `all`.
/// Returns `(removed, still there)`.
fn drop_v6(
    e: &Entry,
    p: &Provider,
    prev: &EntryState,
    remove: bool,
    all: bool,
) -> Result<(Vec<String>, Vec<String>)> {
    let local: Vec<std::net::Ipv6Addr> = netinfo::interfaces()
        .iter()
        .flat_map(|i| &i.addrs)
        .filter_map(|a| a.split('/').next()?.parse().ok())
        .collect();
    let (mut gone, mut left) = (vec![], vec![]);
    for s in crate::records::published_v6(p, &e.host)? {
        if all || remove && ours_v6(&s.data, prev, &local) {
            crate::records::remove_stray(p, &s)?;
            gone.push(s.data);
        } else {
            left.push(s.data);
        }
    }
    if gone.is_empty() {
        return Ok((gone, left));
    }
    // look again: the provider's word is not enough, an ignored request also says OK
    left = crate::records::published_v6(p, &e.host)?
        .into_iter()
        .map(|s| s.data)
        .collect();
    gone.retain(|g| !left.contains(g));
    Ok((gone, left))
}

/// Remove every IPv6 address the zone of entry `name` publishes for its own name.
pub fn clear_v6(h: &Home, cfg: &Config, name: &str) -> Result<String> {
    let e = cfg
        .ddns
        .entries
        .iter()
        .find(|e| e.name == name)
        .context("that entry is gone")?;
    let p = provider_of(cfg, e).context("its DNS account is gone")?;
    let (gone, left) = drop_v6(e, p, &EntryState::default(), true, true)?;
    let mut st = load_state(h);
    if let Some(s) = st.get_mut(name) {
        s.stray = left.join(", ");
        save_state(h, &st);
    }
    if !left.is_empty() {
        bail!(
            "{} still publishes {}: the provider did not remove it",
            e.host,
            left.join(", ")
        );
    }
    Ok(format!("removed {} from {}", gone.join(", "), e.host))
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
    /// IPv6 addresses the provider still publishes although IPv6 is off here
    #[serde(default)]
    pub stray: String,
    /// IPv6 on auto: whether it is published and why
    #[serde(default)]
    pub v6_note: String,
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

pub(crate) fn lookup_v4(url: &str) -> Result<String> {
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
        let iface = (!e.iface.is_empty()).then_some(e.iface.as_str());
        let mut mode = e.ipv6;
        // Bastion decided against IPv6: then nothing may be left of it at the provider
        let mut banned = false;
        if mode == V6Mode::Auto {
            use crate::router::V6Verdict;
            let had = !prev.ipv6.is_empty();
            let (publish, why) = match crate::router::v6_verdict(h, cfg, e) {
                V6Verdict::Yes(why) => (true, why),
                V6Verdict::No(why) => {
                    banned = true;
                    (false, why)
                }
                // nothing known yet: leave it as it is
                V6Verdict::Unknown => (had, "the router has not been asked yet".into()),
            };
            let here = netinfo::global_ipv6(iface).is_some();
            mode = if publish && here {
                V6Mode::Address
            } else {
                V6Mode::Off
            };
            next.v6_note = match (publish, here) {
                (true, true) => format!("published: {why}"),
                (true, false) => "not published: this machine has no public IPv6 address".into(),
                (false, _) => format!("not published: {why}"),
            };
        }
        if mode != V6Mode::Off {
            let Some((ip, plen, _)) = netinfo::global_ipv6(iface) else {
                bail!(
                    "no public IPv6 address found (interface: {})",
                    iface.unwrap_or("any")
                );
            };
            match mode {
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
                V6Mode::Off | V6Mode::Auto => {}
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
        if mode == V6Mode::Off && !prev.ipv6.is_empty() {
            // DuckDNS cannot forget only one of the two
            acct.kind.forget_duck(&e.host)?;
        }
        next.message = if send {
            acct.kind.update(&u)?
        } else {
            prev.message.clone()
        };
        next.ok = true;
        next.names_at = prev.names_at;
        next.stray = prev.stray.clone();
        if look && mode == V6Mode::Off {
            // just switched off, or asked for by hand; otherwise only look
            let remove = force || banned || !prev.ipv6.is_empty() || !prev.prefix.is_empty();
            match drop_v6(e, &acct.kind, &prev, remove, banned) {
                Ok((gone, left)) => {
                    next.stray = left.join(", ");
                    if !gone.is_empty() {
                        next.message =
                            format!("{} · removed IPv6 {}", next.message, gone.join(", "));
                    }
                    if !left.is_empty() {
                        next.message =
                            format!("{} · still publishes IPv6 {}", next.message, next.stray);
                    }
                }
                Err(err) if remove => {
                    // so that it is tried again next time
                    next.ipv6 = prev.ipv6.clone();
                    next.prefix = prev.prefix.clone();
                    next.message = format!(
                        "{} · could not check for an old IPv6 address: {err:#}",
                        next.message
                    );
                }
                Err(_) => {}
            }
        } else if mode != V6Mode::Off {
            next.stray.clear();
        }
        if look {
            match keep_names(cfg, e, &acct.kind) {
                Ok(added) => {
                    next.names_at = now();
                    if !added.is_empty() {
                        next.message = format!("{} · added {}", next.message, added.join(", "));
                    }
                }
                // looked at again the next time
                Err(err) if crate::http::passing(&err) && prev.names_at != 0 => next.names_at = 0,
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
                stray: prev.stray.clone(),
                v6_note: prev.v6_note.clone(),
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
