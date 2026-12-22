use crate::ddns::DdnsConfig;
use crate::dnsprov::Account;
use crate::girust::GirustConfig;
use crate::nameserver::NsConfig;
use crate::ui::UiConfig;
use crate::{
    dns::DnsConfig,
    l4::L4Config,
    paths::{Home, write_private},
    proxy::ProxyConfig,
    wg::WgConfig,
};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::sync::Mutex;
use toml::Value;

/// A command that shows up as a tab in the embedded terminal (e.g. `btop`, `lazygit`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Addon {
    pub name: String,
    pub command: String,
}

/// The single source of truth. Everything else (rpxy configs, wg-quick files,
/// resolver files) is generated from this.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub proxy: ProxyConfig,
    #[serde(default)]
    pub l4: L4Config,
    /// "Open this port" entries; Bastion derives the proxy setup from them.
    #[serde(default)]
    pub ports: Vec<crate::ports::Expose>,
    /// Where the sites Bastion hosts itself are served (loopback).
    #[serde(default)]
    pub sites: crate::sites::SitesConfig,
    /// Port forwarding on the home router (UPnP).
    #[serde(default)]
    pub router: crate::router::RouterConfig,
    #[serde(default)]
    pub wireguard: WgConfig,
    #[serde(default)]
    pub dns: DnsConfig,
    #[serde(default)]
    pub nameserver: NsConfig,
    #[serde(default)]
    pub girust: GirustConfig,
    #[serde(default)]
    pub ui: UiConfig,
    /// Self-update settings.
    #[serde(default)]
    pub update: crate::selfupdate::UpdateConfig,
    /// Accounts at DNS providers, shared by dynamic DNS and DNS-01 certificates.
    #[serde(default)]
    pub dns_accounts: Vec<Account>,
    #[serde(default)]
    pub ddns: DdnsConfig,
    /// Certificates obtained through ACME DNS-01.
    #[serde(default)]
    pub certs: Vec<crate::acme::CertEntry>,
    #[serde(default, rename = "addon")]
    pub addons: Vec<Addon>,
    /// what these settings looked like when last read or written, to notice what others changed
    #[serde(skip)]
    base: Base,
}

#[derive(Debug, Default)]
struct Base(Mutex<Option<Value>>);

impl Base {
    fn get(&self) -> Option<Value> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
    fn set(&self, v: Value) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(v);
    }
}

impl Clone for Base {
    fn clone(&self) -> Self {
        Self(Mutex::new(self.get()))
    }
}

impl Config {
    pub fn load(home: &Home) -> Result<Self> {
        let p = home.config_file();
        if !p.exists() {
            return Ok(Config::default());
        }
        let s = std::fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?;
        let mut c: Config =
            toml::from_str(&s).with_context(|| format!("parsing {}", p.display()))?;
        // 127.0.0.1 was the old default and got written into saved configs; only keep it when chosen
        if !c.girust.host_chosen && c.girust.host == "127.0.0.1" {
            c.girust.host = "0.0.0.0".into();
        }
        c.base.set(Value::try_from(&c)?);
        Ok(c)
    }

    /// Saved 0600 because it contains WireGuard private keys.
    ///
    /// The file may have been changed since these settings were read (the command line, another
    /// dashboard, an editor). Only what changed *here* is written over it, the rest is kept.
    /// Returns the settings that were changed in both places; there this side wins.
    /// `self` does not learn the other side's changes: [`Config::load`] again for that.
    pub fn save(&self, home: &Home) -> Result<Vec<String>> {
        home.ensure()?;
        let lock = std::fs::File::create(home.run_dir().join("config.lock"))?;
        lock.lock()?;
        let mine = Value::try_from(self)?;
        let mut clash = vec![];
        let merged = match self.base.get() {
            Some(base) if base != mine || home.config_file().exists() => {
                let disk = if home.config_file().exists() {
                    Config::load(home).context(
                        "not saved, because the settings file was changed and has a mistake in it",
                    )?
                } else {
                    self.clone()
                };
                let disk = Value::try_from(&disk)?;
                merge(Some(&base), Some(&mine), Some(&disk), "", &mut clash)
                    .unwrap_or_else(|| mine.clone())
            }
            _ => mine.clone(),
        };
        // through Config, for its own order of sections; this also proves the result can be read
        let merged: Config = merged.try_into().context("merging the settings")?;
        write_private(&home.config_file(), &toml::to_string_pretty(&merged)?)?;
        self.base.set(mine);
        Ok(clash)
    }

    /// Same settings? (Whatever was read or written when.)
    pub fn same_as(&self, other: &Config) -> bool {
        Value::try_from(self).ok() == Value::try_from(other).ok()
    }
}

/// The names in a list of named things, unless it is some other list or names repeat.
fn names(v: &Value) -> Option<Vec<&str>> {
    let mut out: Vec<&str> = vec![];
    for x in v.as_array()? {
        let n = x.get("name")?.as_str()?;
        if out.contains(&n) {
            return None;
        }
        out.push(n);
    }
    Some(out)
}

fn named<'a>(v: Option<&'a Value>, name: &str) -> Option<&'a Value> {
    v?.as_array()?
        .iter()
        .find(|x| x.get("name").and_then(Value::as_str) == Some(name))
}

/// Three-way merge; `None` = not there. Lists of named entries are merged entry by entry, keeping
/// our order, so that positions stay what they were unless the other side deleted something.
fn merge(
    base: Option<&Value>,
    mine: Option<&Value>,
    disk: Option<&Value>,
    at: &str,
    clash: &mut Vec<String>,
) -> Option<Value> {
    if mine == base {
        return disk.cloned();
    }
    if disk == base || disk == mine {
        return mine.cloned();
    }
    let sub = |k: &str| {
        if at.is_empty() {
            k.to_string()
        } else {
            format!("{at}.{k}")
        }
    };
    if let (Some(Value::Table(m)), Some(Value::Table(d))) = (mine, disk) {
        let b = base.and_then(Value::as_table);
        let mut out = toml::Table::new();
        for k in m.keys().chain(d.keys().filter(|k| !m.contains_key(*k))) {
            if let Some(v) = merge(b.and_then(|b| b.get(k)), m.get(k), d.get(k), &sub(k), clash) {
                out.insert(k.clone(), v);
            }
        }
        return Some(Value::Table(out));
    }
    let list = |v: Option<&Value>| match v {
        // an empty list is not written at all
        None => true,
        Some(v) => names(v).is_some(),
    };
    if (mine.is_some_and(Value::is_array) || disk.is_some_and(Value::is_array))
        && list(base)
        && list(mine)
        && list(disk)
    {
        let m = mine.and_then(names).unwrap_or_default();
        let d = disk.and_then(names).unwrap_or_default();
        let mut out = vec![];
        for n in m.iter().chain(d.iter().filter(|n| !m.contains(n))) {
            out.extend(merge(
                named(base, n),
                named(mine, n),
                named(disk, n),
                &sub(n),
                clash,
            ));
        }
        return Some(Value::Array(out));
    }
    clash.push(at.to_string());
    mine.cloned()
}
