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
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{path::PathBuf, sync::Mutex};
use toml::Value;

/// A command that shows up as a tab in the embedded terminal (e.g. `btop`, `lazygit`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Addon {
    pub name: String,
    pub command: String,
}

/// The format this program writes. Older programs do not know the number and leave it out, which is
/// how their writes are recognised: see [`Config::load`].
pub const FORMAT: u32 = 1;

/// The single source of truth. Everything else (rpxy configs, wg-quick files,
/// resolver files) is generated from this.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Config {
    /// Which format the file has ([`FORMAT`]). Missing = written by Bastion 0.16 or older.
    #[serde(default)]
    pub version: u32,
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
    /// Apps in containers.
    #[serde(default)]
    pub containers: crate::apps::AppsConfig,
    /// Sections others wrote.
    #[serde(default)]
    pub plugins: crate::plugins::PluginsConfig,
    #[serde(default)]
    pub backup: crate::backup::BackupConfig,
    #[serde(default)]
    pub stalwart: crate::stalwart::StalwartConfig,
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

/// The settings as we last knew them, to put back what an older program overwrites.
fn last_file(h: &Home) -> PathBuf {
    h.run_dir().join("bastion.last.toml")
}

/// Where a file written by an older program is put aside.
pub fn set_aside(h: &Home) -> PathBuf {
    h.root.join("bastion.toml.old-version")
}

pub fn log_path(h: &Home) -> PathBuf {
    h.log_dir().join("settings.log")
}

fn lock(h: &Home) -> Result<std::fs::File> {
    let f = std::fs::File::create(h.run_dir().join("config.lock"))?;
    f.lock()?;
    Ok(f)
}

/// Which settings differ, by name only: values may be secrets. IPv6 modes are shown.
fn changes(old: &Value, new: &Value) -> Vec<String> {
    fn walk(a: Option<&Value>, b: Option<&Value>, at: &str, out: &mut Vec<String>) {
        if a == b {
            return;
        }
        let sub = |k: &str| {
            if at.is_empty() {
                k.to_string()
            } else {
                format!("{at}.{k}")
            }
        };
        match (a, b) {
            (Some(Value::Table(x)), Some(Value::Table(y))) => {
                for k in x.keys().chain(y.keys().filter(|k| !x.contains_key(*k))) {
                    walk(x.get(k), y.get(k), &sub(k), out);
                }
            }
            (Some(x), Some(y)) if names(x).is_some() && names(y).is_some() => {
                let (m, n) = (names(x).unwrap_or_default(), names(y).unwrap_or_default());
                for k in m.iter().chain(n.iter().filter(|k| !m.contains(k))) {
                    walk(named(a, k), named(b, k), &sub(k), out);
                }
            }
            _ => {
                let mode =
                    |v: Option<&Value>| v.and_then(Value::as_str).unwrap_or("(none)").to_string();
                out.push(if at.starts_with("ddns.") && at.ends_with(".ipv6") {
                    format!("{at}: {} -> {}", mode(a), mode(b))
                } else if a.is_none() {
                    format!("{at} added")
                } else if b.is_none() {
                    format!("{at} removed")
                } else {
                    at.to_string()
                });
            }
        }
    }
    let mut out = vec![];
    walk(Some(old), Some(new), "", &mut out);
    out
}

/// One line per change in `logs/settings.log`, so it can be traced who changed what.
fn note(h: &Home, who: &str, what: &str) {
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path(h))
    {
        let _ = writeln!(f, "[{}] {who}: {what}", crate::ddns::now());
    }
}

fn me() -> String {
    let cmd: Vec<String> = std::env::args().skip(1).take(4).collect();
    format!(
        "bastion {} pid {} ({})",
        env!("CARGO_PKG_VERSION"),
        std::process::id(),
        if cmd.is_empty() {
            "dashboard".to_string()
        } else {
            cmd.join(" ")
        }
    )
}

impl Config {
    /// Read the settings. A file without a format number was written by Bastion 0.16 or older:
    /// the first time that is an update, and the settings are converted. Later it means that an old
    /// window, still open, wrote its outdated copy over ours; then ours are put back.
    pub fn load(home: &Home) -> Result<Self> {
        Self::read(home, false)
    }

    fn parse(home: &Home, text: &str) -> Result<Self> {
        toml::from_str(text).with_context(|| format!("parsing {}", home.config_file().display()))
    }

    fn read(home: &Home, locked: bool) -> Result<Self> {
        let p = home.config_file();
        if !p.exists() {
            return Ok(Config::default());
        }
        let get =
            || std::fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()));
        let mut text = get()?;
        let mut c = Self::parse(home, &text)?;
        let known = std::fs::read_to_string(last_file(home)).ok();
        if known.as_ref() != Some(&text) && (known.is_some() || c.version > 0) {
            // somebody else wrote it. Look again with the lock held: it may have been one of us
            let held = if locked { None } else { lock(home).ok() };
            if locked || held.is_some() {
                text = get()?;
                c = Self::parse(home, &text)?;
                let known = std::fs::read_to_string(last_file(home)).ok();
                let ours = known.as_ref().and_then(|k| Self::parse(home, k).ok());
                if let (0, Some(k), Some(ours)) = (c.version, &known, ours) {
                    let what = changes(&Value::try_from(&ours)?, &Value::try_from(&c)?);
                    write_private(&set_aside(home), &text)?;
                    write_private(&p, k)?;
                    note(
                        home,
                        "an older Bastion that is still open",
                        &format!("wrote its old settings; undone ({})", what.join(", ")),
                    );
                    c = ours;
                } else if c.version > 0 && known.as_ref() != Some(&text) {
                    if let Some(ours) = known.and_then(|k| Self::parse(home, &k).ok()) {
                        let what = changes(&Value::try_from(&ours)?, &Value::try_from(&c)?);
                        if !what.is_empty() {
                            note(home, "an editor or another program", &what.join(", "));
                        }
                    }
                    let _ = write_private(&last_file(home), &text);
                }
            }
        }
        c.convert();
        c.base.set(Value::try_from(&c)?);
        Ok(c)
    }

    /// Bring settings of an older format up to date.
    fn convert(&mut self) {
        // 127.0.0.1 was the old default and got written into saved configs; only keep it when chosen
        if !self.girust.host_chosen && self.girust.host == "127.0.0.1" {
            self.girust.host = "0.0.0.0".into();
        }
        if self.version == 0 {
            // Bastion used to pick this by itself without knowing whether visitors get in
            for e in &mut self.ddns.entries {
                if e.ipv4 && e.ipv6 == crate::ddns::V6Mode::Address {
                    e.ipv6 = crate::ddns::V6Mode::Auto;
                }
            }
            self.version = FORMAT;
        }
    }

    /// Write converted settings back at once, so that older programs are recognised from then on.
    pub fn upgrade(home: &Home) -> Result<()> {
        let Ok(text) = std::fs::read_to_string(home.config_file()) else {
            return Ok(());
        };
        let old = Self::parse(home, &text)?;
        if old.version > 0 || last_file(home).exists() {
            return Ok(());
        }
        let new = Self::load(home)?;
        new.save(home)?;
        let what = changes(&Value::try_from(&old)?, &Value::try_from(&new)?);
        note(
            home,
            &me(),
            &format!("converted the settings: {}", what.join(", ")),
        );
        Ok(())
    }

    /// Saved 0600 because it contains WireGuard private keys.
    ///
    /// The file may have been changed since these settings were read (the command line, another
    /// dashboard, an editor). Only what changed *here* is written over it, the rest is kept.
    /// Returns the settings that were changed in both places; there this side wins.
    /// `self` does not learn the other side's changes: [`Config::load`] again for that.
    pub fn save(&self, home: &Home) -> Result<Vec<String>> {
        home.ensure()?;
        let _lock = lock(home)?;
        let mut mine = self.clone();
        mine.version = FORMAT;
        let mine = Value::try_from(&mine)?;
        let disk = if home.config_file().exists() {
            let d = Config::read(home, true).context(
                "not saved, because the settings file was changed and has a mistake in it",
            )?;
            if d.version > FORMAT {
                bail!(
                    "not saved: a newer Bastion has written the settings. Close this one and open it again"
                );
            }
            Some(Value::try_from(&d)?)
        } else {
            None
        };
        let mut clash = vec![];
        let merged = match (self.base.get(), &disk) {
            (Some(base), Some(disk)) => merge(Some(&base), Some(&mine), Some(disk), "", &mut clash)
                .unwrap_or_else(|| mine.clone()),
            _ => mine.clone(),
        };
        // through Config, for its own order of sections; this also proves the result can be read
        let merged: Config = merged.try_into().context("merging the settings")?;
        let text = toml::to_string_pretty(&merged)?;
        write_private(&home.config_file(), &text)?;
        let _ = write_private(&last_file(home), &text);
        if let Some(disk) = disk {
            let what = changes(&disk, &Value::try_from(&merged)?);
            if !what.is_empty() {
                note(home, &me(), &what.join(", "));
            }
        }
        self.base.set(mine);
        Ok(clash)
    }

    /// Write these settings over whatever is there (restoring a backup).
    pub fn replace(mut self, home: &Home) -> Result<()> {
        self.convert();
        self.base = Base::default();
        self.save(home).map(|_| ())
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
