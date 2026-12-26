//! Backups of everything Bastion looks after, one folder per backup, made while things run:
//!
//! * `settings.tar.gz`: bastion.toml (with its passwords and keys), certificates, WireGuard, zones
//! * `sites.tar.gz`: the pages hosted here
//! * `stalwart/`: Stalwart's own backup of its database (mail, calendars, contacts, files)
//! * `girust.tar.gz`: girust's own backup (repositories and database)
//! * `apps/`: the data of the apps in containers
//! * `plugins.tar.gz`: the plugins and what they keep
//! * `backup.json`: written last; a folder without it is unfinished
//!
//! Copies on other devices are the business of [`crate::remote`].
//!
//! A restore never deletes: what was there is moved to `before-restore-…` first, and moved back when
//! something goes wrong.

use crate::{
    config::Config,
    ddns::now,
    paths::Home,
    ports::Kind,
    remote::{self, Remote},
    service::{Service, Status},
    stalwart::StalwartConfig,
};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct BackupConfig {
    /// every night; `None` = never decided, so Bastion may suggest it
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto: Option<bool>,
    /// empty = `backups` in Bastion's own folder
    pub folder: String,
    /// a second copy, e.g. on a USB drive; empty = none
    pub copy_to: String,
    /// how many to keep
    pub keep: usize,
    /// local time, 0-23
    pub hour: u8,
    /// other devices that get a copy
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub remotes: Vec<Remote>,
    /// locks the copies on other devices; empty = they can be read there
    #[serde(skip_serializing_if = "String::is_empty")]
    pub password: String,
}

impl Default for BackupConfig {
    fn default() -> Self {
        Self {
            auto: None,
            folder: String::new(),
            copy_to: String::new(),
            keep: 7,
            hour: 3,
            remotes: vec![],
            password: String::new(),
        }
    }
}

impl BackupConfig {
    pub fn on(&self) -> bool {
        self.auto == Some(true)
    }
    pub fn folder(&self, h: &Home) -> PathBuf {
        if self.folder.is_empty() {
            h.root.join("backups")
        } else {
            PathBuf::from(&self.folder)
        }
    }
    pub fn validate(&self) -> Result<()> {
        if !(1..=365).contains(&self.keep) {
            bail!("keep between 1 and 365 backups");
        }
        if self.hour > 23 {
            bail!("the hour is 0 to 23");
        }
        for f in [&self.folder, &self.copy_to] {
            if !f.is_empty() && !Path::new(f).is_absolute() {
                bail!("'{f}' must be a full path, e.g. /mnt/usb/backups");
            }
        }
        // made if missing for the first, but a missing second one means the drive is not there
        if !self.copy_to.is_empty() && !Path::new(&self.copy_to).is_dir() {
            bail!(
                "{} does not exist: is the drive connected? Make the folder on it first",
                self.copy_to
            );
        }
        Ok(())
    }
}

/// What can be backed up and restored on its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Part {
    Settings,
    Sites,
    Cloud,
    Git,
    Apps,
    Plugins,
}

impl Part {
    pub const ALL: [Part; 6] = [
        Self::Settings,
        Self::Sites,
        Self::Cloud,
        Self::Git,
        Self::Apps,
        Self::Plugins,
    ];
    pub fn id(self) -> &'static str {
        match self {
            Self::Settings => "settings",
            Self::Sites => "sites",
            Self::Cloud => "cloud",
            Self::Git => "git",
            Self::Apps => "apps",
            Self::Plugins => "plugins",
        }
    }
    pub fn title(self) -> &'static str {
        match self {
            Self::Settings => "Bastion's settings and certificates",
            Self::Sites => "hosted sites",
            Self::Cloud => "Mail & Cloud",
            Self::Git => "git server",
            Self::Apps => "your apps",
            Self::Plugins => "plugins",
        }
    }
    fn file(self) -> &'static str {
        match self {
            Self::Settings => "settings.tar.gz",
            Self::Sites => "sites.tar.gz",
            Self::Cloud => "stalwart",
            Self::Git => "girust.tar.gz",
            Self::Apps => "apps",
            Self::Plugins => "plugins.tar.gz",
        }
    }
}

const PREFIX: &str = "bastion-";
const MANIFEST: &str = "backup.json";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Manifest {
    pub time: u64,
    pub version: String,
    pub parts: Vec<Part>,
    pub bytes: u64,
    /// what should be in it but could not be saved, and why
    #[serde(default)]
    pub missed: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct Set {
    pub path: PathBuf,
    pub name: String,
    pub info: Manifest,
}

/// How the last one went, in `run/backup.json`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub tried: u64,
    pub ok_at: u64,
    pub error: String,
    /// why the second copy is missing
    pub copy_error: String,
    /// by the name of the other device
    pub remotes: BTreeMap<String, Sent>,
}

/// How it went with one other device.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Sent {
    /// the newest backup that is there
    pub last: String,
    pub ok_at: u64,
    pub tried: u64,
    pub error: String,
}

pub fn load_state(h: &Home) -> State {
    std::fs::read_to_string(h.run_dir().join("backup.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_state(h: &Home, s: &State) {
    let _ = std::fs::write(
        h.run_dir().join("backup.json"),
        serde_json::to_string_pretty(s).unwrap_or_default(),
    );
}

/// Finished backups in a folder, newest first.
pub fn list(folder: &Path) -> Vec<Set> {
    let mut v: Vec<Set> = std::fs::read_dir(folder)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            if !name.starts_with(PREFIX) || name.ends_with(".part") {
                return None;
            }
            let text = std::fs::read_to_string(e.path().join(MANIFEST)).ok()?;
            Some(Set {
                path: e.path(),
                name,
                info: serde_json::from_str(&text).ok()?,
            })
        })
        .collect();
    v.sort_by_key(|s| std::cmp::Reverse(s.info.time));
    v
}

fn size(p: &Path) -> u64 {
    let Ok(m) = std::fs::symlink_metadata(p) else {
        return 0;
    };
    if m.is_dir() {
        std::fs::read_dir(p)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| size(&e.path()))
            .sum()
    } else {
        m.len()
    }
}

fn free(p: &Path) -> u64 {
    nix::sys::statvfs::statvfs(p).map_or(u64::MAX, |s| s.blocks_available() * s.fragment_size())
}

fn private_dir(p: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(p)
        .with_context(|| format!("creating {}", p.display()))?;
    // some drives (FAT) have no permissions
    let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700));
    Ok(())
}

fn date(format: &str) -> String {
    Command::new("date")
        .arg(format)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

/// Pack `names` (relative to `dir`, missing ones are left out).
fn pack(out: &Path, dir: &Path, names: &[&str]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let have: Vec<&&str> = names.iter().filter(|n| dir.join(n).exists()).collect();
    let f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(out)?;
    let o = Command::new("tar")
        .arg("-czf")
        .arg("-")
        // what a plugin can fetch again
        .args((names == ["plugins"]).then_some("--exclude=plugins/*/data/cache"))
        .arg("-C")
        .arg(dir)
        .arg("--")
        .args(have)
        .stdout(f)
        .output()
        .context("running tar")?;
    // 1 = a file changed while it was read, which is fine
    if !o.status.success() && o.status.code() != Some(1) {
        bail!("tar: {}", String::from_utf8_lossy(&o.stderr).trim());
    }
    Ok(())
}

fn unpack(from: &Path, dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    let o = Command::new("tar")
        .arg("-xzpf")
        .arg(from)
        .arg("-C")
        .arg(dir)
        .output()
        .context("running tar")?;
    if !o.status.success() {
        bail!("tar: {}", String::from_utf8_lossy(&o.stderr).trim());
    }
    Ok(())
}

const SETTINGS: [&str; 7] = [
    "bastion.toml",
    "acme",
    "wireguard",
    "zones",
    "stalwart/mail.json",
    "stalwart/visitors",
    // the key other devices know us by
    "ssh",
];

/// Folders of hosted sites that are not in Bastion's own place.
fn outside_sites(h: &Home, cfg: &Config) -> Vec<PathBuf> {
    let own = h.root.join("sites");
    let mut v: Vec<PathBuf> = cfg
        .ports
        .iter()
        .filter(|e| e.kind == Kind::Site)
        .map(|e| PathBuf::from(&e.target))
        .filter(|p| p.is_dir() && !p.starts_with(&own))
        .collect();
    v.sort();
    v.dedup();
    v
}

/// What there is to back up here.
pub fn parts(h: &Home, cfg: &Config) -> Vec<Part> {
    let mut v = vec![Part::Settings];
    if h.root.join("sites").is_dir() || !outside_sites(h, cfg).is_empty() {
        v.push(Part::Sites);
    }
    if cfg.stalwart.ready() {
        v.push(Part::Cloud);
    }
    if Service::Girust.binary(h).is_some() && cfg.girust.data_path(h).is_dir() {
        v.push(Part::Git);
    }
    if !cfg.containers.apps.is_empty() {
        v.push(Part::Apps);
    }
    if !cfg.plugins.list.is_empty() {
        v.push(Part::Plugins);
    }
    v
}

/// Something that would hurt to lose?
pub fn worth_it(h: &Home, cfg: &Config) -> bool {
    parts(h, cfg)
        .iter()
        .any(|p| matches!(p, Part::Cloud | Part::Git | Part::Apps))
}

fn lock(h: &Home) -> Result<std::fs::File> {
    let f = std::fs::File::create(h.run_dir().join("backup.lock"))?;
    if f.try_lock().is_err() {
        bail!("a backup or restore is running already");
    }
    Ok(f)
}

/// Make a backup now. Returns what to tell the user.
pub fn run(h: &Home, cfg: &Config) -> Result<String> {
    h.ensure()?;
    let _lock = lock(h)?;
    let mut st = load_state(h);
    st.tried = now();
    let made = make(h, cfg);
    let r = match made {
        Ok(set) => {
            st.ok_at = now();
            st.error = if set.info.missed.is_empty() {
                String::new()
            } else {
                format!("incomplete, without {}", set.info.missed.join("; "))
            };
            prune(&cfg.backup.folder(h), cfg.backup.keep);
            let copied = copy(h, cfg, &set);
            st.copy_error = copied
                .as_ref()
                .err()
                .map(|e| format!("{e:#}"))
                .unwrap_or_default();
            let what: Vec<&str> = set.info.parts.iter().map(|p| p.title()).collect();
            let mut m = format!(
                "backed up {} ({})",
                what.join(", "),
                crate::netinfo::human_bytes(set.info.bytes)
            );
            if !st.error.is_empty() {
                m = format!("{} · {m}", st.error);
            }
            match copied {
                Ok(true) => m.push_str(" · second copy made"),
                Ok(false) => {}
                Err(e) => m.push_str(&format!(" · NO second copy: {e:#}")),
            }
            save_state(h, &st);
            for l in send_to(h, cfg, &set, &mut st, |_| true) {
                m.push_str(&format!(" · {l}"));
            }
            Ok(m)
        }
        Err(e) => {
            st.error = format!("{e:#}");
            Err(e)
        }
    };
    save_state(h, &st);
    r
}

fn make(h: &Home, cfg: &Config) -> Result<Set> {
    let folder = cfg.backup.folder(h);
    private_dir(&folder)?;
    // leftovers of a backup that was cut short; we hold the lock, so nobody is writing them
    for e in std::fs::read_dir(&folder)?.flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if n.starts_with(PREFIX) && n.ends_with(".part") {
            let _ = std::fs::remove_dir_all(e.path());
            let _ = std::fs::remove_file(e.path());
        }
        if n.strip_prefix("fetched-").is_some_and(remote::is_archive) {
            let _ = std::fs::remove_file(e.path());
        }
    }
    let parts = parts(h, cfg);
    let need: u64 = parts
        .iter()
        .map(|p| match p {
            Part::Settings => 0,
            Part::Sites => {
                size(&h.root.join("sites"))
                    + outside_sites(h, cfg).iter().map(|p| size(p)).sum::<u64>()
            }
            Part::Cloud => size(&StalwartConfig::data_path(h)),
            Part::Git => size(&cfg.girust.data_path(h)),
            // only the engine knows
            Part::Apps => 0,
            Part::Plugins => {
                let all = h.root.join("plugins");
                let again: u64 = cfg
                    .plugins
                    .list
                    .iter()
                    .map(|p| size(&all.join(&p.name).join("data/cache")))
                    .sum();
                size(&all).saturating_sub(again)
            }
        })
        .sum::<u64>()
        + (50 << 20);
    if free(&folder) < need {
        bail!(
            "not enough room in {}: up to {} needed, {} free",
            folder.display(),
            crate::netinfo::human_bytes(need),
            crate::netinfo::human_bytes(free(&folder))
        );
    }
    let name = format!("{PREFIX}{}", date("+%Y%m%d-%H%M%S"));
    let tmp = folder.join(format!("{name}.part"));
    private_dir(&tmp)?;
    let done = (|| -> Result<Manifest> {
        let (mut kept, mut missed) = (vec![], vec![]);
        for p in &parts {
            let out = tmp.join(p.file());
            let r = match p {
                Part::Settings => pack(&out, &h.root, &SETTINGS),
                Part::Sites => {
                    pack(&out, &h.root, &["sites"])?;
                    // by their full path, so that they go back to where they were
                    for (i, s) in outside_sites(h, cfg).iter().enumerate() {
                        let rel = s.strip_prefix("/").unwrap_or(s).to_string_lossy();
                        pack(
                            &tmp.join(format!("outside-{i}.tar.gz")),
                            Path::new("/"),
                            &[&rel],
                        )?;
                    }
                    Ok(())
                }
                Part::Cloud => cloud(h, cfg, &out),
                Part::Git => cfg
                    .girust
                    .admin(h, &["backup", "--out", &out.to_string_lossy()])
                    .map(|_| ()),
                Part::Plugins => pack(&out, &h.root, &["plugins"]),
                Part::Apps => private_dir(&out).and_then(|_| crate::apps::save_all(cfg, &out)),
            };
            match r {
                Ok(()) => kept.push(*p),
                // without the settings the rest is worth little
                Err(e) if *p == Part::Settings => return Err(e.context(p.title())),
                Err(e) => {
                    let _ = std::fs::remove_dir_all(&out);
                    let _ = std::fs::remove_file(&out);
                    missed.push(format!("{}: {e:#}", p.title()));
                }
            }
        }
        Ok(Manifest {
            time: now(),
            version: env!("CARGO_PKG_VERSION").into(),
            parts: kept,
            missed,
            bytes: size(&tmp),
        })
    })();
    let info = match done {
        Ok(m) => m,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&tmp);
            return Err(e);
        }
    };
    std::fs::write(tmp.join(MANIFEST), serde_json::to_string_pretty(&info)?)?;
    let path = folder.join(&name);
    std::fs::rename(&tmp, &path)?;
    Ok(Set { path, name, info })
}

/// Stalwart copies its own database consistently while it runs. Stopped, its files can be packed.
fn cloud(h: &Home, cfg: &Config, out: &Path) -> Result<()> {
    private_dir(out)?;
    let c = &cfg.stalwart;
    if !matches!(Service::Stalwart.status(h), Status::Running(_)) {
        return pack(
            &out.join("files.tar.gz"),
            &h.root.join("stalwart"),
            &["data"],
        );
    }
    c.wait()?;
    let r = c.api(json!([[
        "x:DataRetention/get",
        {"ids": ["singleton"], "properties": ["backupTarget"]}, "0"
    ]]))?;
    // somebody may have set up Stalwart's own backups on its admin page
    let before = r[0]["list"][0]["backupTarget"].clone();
    let target = |t: Value| {
        c.api(json!([["x:DataRetention/set", {"update": {"singleton": {"backupTarget": t}}}, "0"]]))
    };
    target(json!({"@type": "FileSystem", "path": out}))?;
    let made = (|| -> Result<()> {
        // a new target counts for the next backup only once the settings are read again
        c.api(json!([
            ["x:Action/set", {"create": {"r": {"@type": "ReloadSettings"}}}, "0"],
            ["x:Task/set", {"create": {"b": {
                "@type": "StoreMaintenance", "maintenanceType": "backup",
                "status": {"@type": "Pending", "due": "2026-01-01T00:00:00Z"},
            }}}, "1"],
        ]))?;
        let finished = || {
            std::fs::read_dir(out)
                .into_iter()
                .flatten()
                .flatten()
                .any(|e| e.path().join("manifest.json").is_file())
        };
        // large mailboxes take long: give up only when nothing grows any more
        let (mut last, mut since) = (0, Instant::now());
        while !finished() {
            std::thread::sleep(Duration::from_millis(500));
            let n = size(out);
            if n != last {
                (last, since) = (n, Instant::now());
            }
            if since.elapsed() > Duration::from_secs(180) {
                bail!("Stalwart did not finish its backup; its log may say why");
            }
        }
        Ok(())
    })();
    let back = if before.is_null() {
        json!({"@type": "Disabled"})
    } else {
        before
    };
    let reset = target(back);
    made?;
    reset.map(|_| ())
}

/// Keep the newest ones, and in any case the newest complete one. Folders that are not finished
/// backups of ours are never touched.
fn prune(folder: &Path, keep: usize) {
    let v = list(folder);
    let whole = v.iter().position(|s| s.info.missed.is_empty());
    for (i, s) in v.iter().enumerate().skip(keep.max(1)) {
        if Some(i) != whole {
            let _ = std::fs::remove_dir_all(&s.path);
        }
    }
}

fn copy(h: &Home, cfg: &Config, set: &Set) -> Result<bool> {
    let to = Path::new(&cfg.backup.copy_to);
    if cfg.backup.copy_to.is_empty() {
        return Ok(false);
    }
    if !to.is_dir() {
        bail!("{} is not there; is the drive connected?", to.display());
    }
    if to.canonicalize()? == cfg.backup.folder(h).canonicalize()? {
        bail!("the second folder is the same as the first");
    }
    if free(to) < set.info.bytes + (10 << 20) {
        bail!("{} is full", to.display());
    }
    let tmp = to.join(format!("{}.part", set.name));
    let _ = std::fs::remove_dir_all(&tmp);
    // no -p: drives without owners and permissions would complain
    let o = Command::new("cp")
        .arg("-r")
        .arg(&set.path)
        .arg(&tmp)
        .output()?;
    if !o.status.success() {
        let _ = std::fs::remove_dir_all(&tmp);
        bail!("{}", String::from_utf8_lossy(&o.stderr).trim());
    }
    if size(&tmp) != size(&set.path) {
        let _ = std::fs::remove_dir_all(&tmp);
        bail!("the copy is not complete");
    }
    std::fs::rename(&tmp, to.join(&set.name))?;
    prune(to, cfg.backup.keep);
    Ok(true)
}

/// Bring a backup to the other devices `wanted` picks. One line for each.
fn send_to(
    h: &Home,
    cfg: &Config,
    set: &Set,
    st: &mut State,
    wanted: impl Fn(&Remote) -> bool,
) -> Vec<String> {
    let b = &cfg.backup;
    st.remotes
        .retain(|n, _| b.remotes.iter().any(|r| r.name == *n));
    let to: Vec<&Remote> = b.remotes.iter().filter(|r| !r.off && wanted(r)).collect();
    if to.is_empty() {
        return vec![];
    }
    let end = if b.password.is_empty() { "" } else { ".age" };
    let name = format!("{}.tar{end}", set.name);
    let file = b.folder(h).join(format!("{name}.part"));
    let packed = (|| {
        if free(&b.folder(h)) < set.info.bytes + (20 << 20) {
            bail!("no room in {} to pack it", b.folder(h).display());
        }
        remote::seal(&set.path, &file, &b.password)
    })();
    // an incomplete backup must not push out a complete one
    let keep = if set.info.missed.is_empty() {
        b.keep
    } else {
        0
    };
    let mut out = vec![];
    for r in to {
        let s = st.remotes.entry(r.name.clone()).or_default();
        s.tried = now();
        let sent = match &packed {
            Ok(()) => r.send(h, &file, &name, keep),
            Err(e) => Err(anyhow::anyhow!("{e:#}")),
        };
        out.push(match sent {
            Ok(()) => {
                (s.ok_at, s.last) = (now(), set.name.clone());
                s.error.clear();
                format!("copied to {}", r.name)
            }
            Err(e) => {
                s.error = format!("{e:#}");
                format!("NOT on {}: {e:#}", r.name)
            }
        });
        save_state(h, st);
    }
    let _ = std::fs::remove_file(&file);
    out
}

/// Send the newest backup to one device, or to all that do not have it.
pub fn send_now(h: &Home, cfg: &Config, only: Option<&str>) -> Result<String> {
    let _lock = lock(h)?;
    let Some(set) = list(&cfg.backup.folder(h)).into_iter().next() else {
        bail!("there is no backup yet: make one first (b)");
    };
    let mut st = load_state(h);
    let had = st.clone();
    let l = send_to(h, cfg, &set, &mut st, |r| match only {
        Some(n) => r.name == n,
        None => lacks(&had, r, &set.name),
    });
    if l.is_empty() {
        return Ok("every device has the newest backup".into());
    }
    let m = l.join(" · ");
    if m.contains("NOT on ") {
        bail!("{m}");
    }
    Ok(m)
}

fn lacks(st: &State, r: &Remote, newest: &str) -> bool {
    st.remotes.get(&r.name).is_none_or(|s| s.last != newest)
}

/// Get a backup from another device into the backup folder.
pub fn fetch(h: &Home, cfg: &Config, from: &str, file: &str) -> Result<Set> {
    h.ensure()?;
    let _lock = lock(h)?;
    let Some(r) = cfg.backup.remotes.iter().find(|r| r.name == from) else {
        bail!("there is no device called '{from}'");
    };
    if !remote::is_archive(file) {
        bail!("'{file}' is not a backup");
    }
    let folder = cfg.backup.folder(h);
    private_dir(&folder)?;
    let name = file.trim_end_matches(".age").trim_end_matches(".tar");
    if let Some(s) = list(&folder).into_iter().find(|s| s.name == name) {
        return Ok(s);
    }
    let Some(size) = r.list(h)?.iter().find(|f| f.name == file).map(|f| f.size) else {
        bail!("{file} is not on {from} any more");
    };
    if free(&folder) < 2 * size + (20 << 20) {
        bail!("not enough room in {}", folder.display());
    }
    // ends in .age or .tar, which says how to open it
    let tmp = folder.join(format!("fetched-{file}"));
    let got = r
        .get(h, file, &tmp)
        .and_then(|_| remote::unseal(&tmp, name, &folder, &cfg.backup.password));
    let _ = std::fs::remove_file(&tmp);
    let path = got?;
    match list(&folder).into_iter().find(|s| s.path == path) {
        Some(s) => Ok(s),
        None => bail!("what came from {from} is not a finished backup"),
    }
}

/// Is the second copy on the same disk as the first? Then it does not help when that disk dies.
pub fn same_disk(h: &Home, cfg: &Config) -> bool {
    if load_state(h).remotes.values().any(|s| s.ok_at > 0) {
        return false;
    }
    use std::os::unix::fs::MetadataExt;
    let dev = |p: &Path| std::fs::metadata(p).map(|m| m.dev()).ok();
    let data = dev(&h.root);
    let second = Path::new(&cfg.backup.copy_to);
    data.is_some()
        && data == dev(&cfg.backup.folder(h)).or(data)
        && (cfg.backup.copy_to.is_empty() || dev(second) == data)
}

/// Time for the nightly one?
pub fn due(cfg: &Config, st: &State, now: u64, hour: u8) -> bool {
    if !cfg.backup.on() {
        return false;
    }
    // after a failure try again in an hour, but not all the time
    if st.tried > st.ok_at && now.saturating_sub(st.tried) < 3600 {
        return false;
    }
    let age = now.saturating_sub(st.ok_at);
    // the machine may have been off at that hour
    st.ok_at == 0 || age >= 30 * 3600 || (age >= 20 * 3600 && hour == cfg.backup.hour)
}

/// Called often by the background process.
pub fn tick(h: &Home) {
    let Ok(cfg) = Config::load(h) else { return };
    if !cfg.backup.on() {
        return;
    }
    let hour = date("+%H").parse().unwrap_or(cfg.backup.hour);
    if due(&cfg, &load_state(h), now(), hour) {
        let m = match run(h, &cfg) {
            Ok(m) => m,
            Err(e) => format!("FAILED {e:#}"),
        };
        println!("[{}] backup: {m}", now());
        return;
    }
    // a device that was off gets its copy as soon as it is there again
    let st = load_state(h);
    let Some(newest) = list(&cfg.backup.folder(h)).into_iter().next() else {
        return;
    };
    let waits = cfg.backup.remotes.iter().any(|r| {
        !r.off
            && lacks(&st, r, &newest.name)
            && st
                .remotes
                .get(&r.name)
                .is_none_or(|s| now().saturating_sub(s.tried) > 3600)
    });
    if waits {
        let m = send_now(h, &cfg, None).unwrap_or_else(|e| format!("{e:#}"));
        println!("[{}] backup: {m}", now());
    }
}

// ---------------------------------------------------------------- restore

/// Move something out of the way and remember how to put it back.
struct Aside {
    dir: PathBuf,
    moved: Vec<(PathBuf, PathBuf)>,
}

impl Aside {
    fn new(h: &Home) -> Result<Self> {
        let dir = h
            .root
            .join(format!("before-restore-{}", date("+%Y%m%d-%H%M%S")));
        private_dir(&dir)?;
        Ok(Self { dir, moved: vec![] })
    }
    fn take(&mut self, p: &Path) -> Result<()> {
        if !p.exists() {
            return Ok(());
        }
        let to = self.dir.join(self.moved.len().to_string());
        std::fs::create_dir_all(&to)?;
        let to = to.join(p.file_name().unwrap_or_default());
        // another disk: rename does not work there
        if std::fs::rename(p, &to).is_err() {
            let o = Command::new("mv").arg("--").arg(p).arg(&to).output()?;
            if !o.status.success() {
                bail!("{}", String::from_utf8_lossy(&o.stderr).trim());
            }
        }
        self.moved.push((p.to_path_buf(), to));
        Ok(())
    }
    fn undo(self) {
        for (orig, now_at) in self.moved.into_iter().rev() {
            let _ = std::fs::remove_dir_all(&orig);
            let _ = std::fs::remove_file(&orig);
            let _ = Command::new("mv").arg("--").arg(now_at).arg(orig).output();
        }
        let _ = std::fs::remove_dir_all(self.dir);
    }
}

/// Bring back some parts of a backup. Returns what to tell the user.
pub fn restore(h: &Home, set: &Set, want: &[Part]) -> Result<String> {
    h.ensure()?;
    let _lock = lock(h)?;
    let want: Vec<Part> = Part::ALL.into_iter().filter(|p| want.contains(p)).collect();
    if let Some(p) = want.iter().find(|p| !set.info.parts.contains(p)) {
        bail!("this backup does not contain: {}", p.title());
    }
    // read everything first, so that a damaged backup is noticed before anything is touched
    let work = h.root.join("build").join("restore");
    let _ = std::fs::remove_dir_all(&work);
    private_dir(&work)?;
    let r = (|| {
        unpack(
            &set.path.join(Part::Settings.file()),
            &work.join("settings"),
        )?;
        let old: Config = toml::from_str(
            &std::fs::read_to_string(work.join("settings/bastion.toml"))
                .context("the backup has no settings in it")?,
        )?;
        for (p, s) in [
            (Part::Cloud, Service::Stalwart),
            (Part::Git, Service::Girust),
        ] {
            if want.contains(&p) && s.binary(h).is_none() {
                s.install(h, crate::install::Source::Release)?;
            }
        }
        let mut aside = Aside::new(h)?;
        match put_back(h, set, &want, &old, &work, &mut aside) {
            Ok(()) => Ok(aside.dir.clone()),
            Err(e) => {
                aside.undo();
                // whatever ran before runs again on the old data
                if let Ok(cfg) = Config::load(h) {
                    start_all(h, &cfg, &want);
                    if want.contains(&Part::Apps) {
                        for a in &cfg.containers.apps {
                            let _ = crate::apps::apply(&cfg, a);
                        }
                    }
                }
                Err(e.context("nothing was changed"))
            }
        }
    })();
    let _ = std::fs::remove_dir_all(&work);
    let dir = r?;
    let cfg = Config::load(h)?;
    start_all(h, &cfg, &want);
    // a new machine has no proxies yet
    let mut missing = vec![];
    for s in [Service::Rpxy, Service::RpxyL4] {
        if want.contains(&Part::Settings)
            && s.nothing_to_serve(h, &cfg).is_none()
            && s.binary(h).is_none()
            && let Err(e) = s.install(h, crate::install::Source::Release)
        {
            missing.push(format!("{}: {e:#}", s.id()));
        }
    }
    let (_, mut lines) = crate::ports::sync(h, &cfg);
    lines.extend(missing);
    if crate::daemon::has_work(&cfg)
        && let Err(e) = crate::daemon::start(h)
    {
        lines.push(format!("background process: {e:#}"));
    }
    let what: Vec<&str> = want.iter().map(|p| p.title()).collect();
    let mut m = format!(
        "restored: {}. What was there before is in {}; delete it when all is well",
        what.join(", "),
        dir.display()
    );
    if want.contains(&Part::Apps) {
        m.push_str(" · the apps' data from before stays in the container engine's volumes");
    }
    for l in lines {
        m.push_str(&format!(" · {l}"));
    }
    Ok(m)
}

fn start_all(h: &Home, cfg: &Config, want: &[Part]) {
    for (p, s) in [
        (Part::Cloud, Service::Stalwart),
        (Part::Git, Service::Girust),
    ] {
        if want.contains(&p) && s.nothing_to_serve(h, cfg).is_none() {
            let _ = s.start(h, cfg);
        }
    }
}

fn put_back(
    h: &Home,
    set: &Set,
    want: &[Part],
    old: &Config,
    work: &Path,
    aside: &mut Aside,
) -> Result<()> {
    let mut cfg = Config::load(h)?;
    let here = cfg.plugins.clone();
    if want.contains(&Part::Settings) {
        for n in &SETTINGS {
            // a copy, since the settings file must never be missing
            if *n == "bastion.toml" {
                let keep = aside.dir.join("bastion.toml");
                if h.config_file().exists() {
                    std::fs::copy(h.config_file(), keep)?;
                }
                continue;
            }
            let from = work.join("settings").join(n);
            if from.exists() {
                aside.take(&h.root.join(n))?;
                if let Some(p) = h.root.join(n).parent() {
                    std::fs::create_dir_all(p)?;
                }
                std::fs::rename(from, h.root.join(n))?;
            }
        }
        let now = std::mem::replace(&mut cfg, old.clone());
        // from before there were other devices: where it may have come from just now
        if cfg.backup.remotes.is_empty() {
            cfg.backup.remotes = now.backup.remotes;
            cfg.backup.password = now.backup.password;
        }
        // the data that is there stays the one in use
        for a in &mut cfg.containers.apps {
            if let Some(n) = now.containers.apps.iter().find(|n| n.name == a.name) {
                a.generation = n.generation;
            }
        }
    }
    if want.contains(&Part::Sites) {
        aside.take(&h.root.join("sites"))?;
        unpack(&set.path.join(Part::Sites.file()), &h.root)?;
        for i in 0.. {
            let f = set.path.join(format!("outside-{i}.tar.gz"));
            if !f.exists() {
                break;
            }
            if let Some(p) = outside_target(&f)? {
                aside.take(&p)?;
            }
            unpack(&f, Path::new("/"))?;
        }
    }
    if want.contains(&Part::Cloud) {
        Service::Stalwart.stop(h)?;
        let data = StalwartConfig::data_path(h);
        aside.take(&data)?;
        private_dir(&data)?;
        let from = set.path.join(Part::Cloud.file());
        if from.join("files.tar.gz").exists() {
            unpack(&from.join("files.tar.gz"), &h.root.join("stalwart"))?;
        } else {
            let conf = Service::Stalwart.config_path(h);
            std::fs::write(&conf, StalwartConfig::render(h))?;
            let bin = Service::Stalwart
                .binary(h)
                .context("Stalwart is not installed")?;
            let o = Command::new(bin)
                .arg("--config")
                .arg(&conf)
                .arg("--restore-backup")
                .arg(&from)
                .env("TMPDIR", crate::stalwart::temp_dir(h)?)
                .output()?;
            if !o.status.success() {
                let text = format!(
                    "{}{}",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                );
                bail!("Stalwart: {}", crate::service::strip_ansi(text.trim()));
            }
        }
        // its password for Bastion is the one of that time
        cfg.stalwart = old.stalwart.clone();
        // ports and records are looked at anew
        for n in ["visitors", "max-file"] {
            let _ = std::fs::remove_file(h.root.join("stalwart").join(n));
        }
        crate::mailout::forget(h);
    }
    if want.contains(&Part::Git) {
        Service::Girust.stop(h)?;
        let data = cfg.girust.data_path(h);
        aside.take(&data)?;
        // girust insists on a new or empty folder
        cfg.girust.admin(
            h,
            &[
                "restore",
                "--in",
                &set.path.join(Part::Git.file()).to_string_lossy(),
            ],
        )?;
    }
    if want.contains(&Part::Apps) {
        // an app that exists here keeps its data under the old number; the backup's gets a new one
        let mut c = old.containers.clone();
        c.engine = cfg.containers.engine.clone();
        for a in &mut c.apps {
            let here = cfg.containers.apps.iter().find(|n| n.name == a.name);
            a.generation = a.generation.max(here.map_or(0, |n| n.generation));
        }
        // apps added since the backup stay
        for a in &cfg.containers.apps {
            if !c.apps.iter().any(|n| n.name == a.name) {
                c.apps.push(a.clone());
            }
        }
        cfg.containers = c;
        crate::apps::load_all(&mut cfg, &set.path.join(Part::Apps.file()))?;
        crate::apps::sync_rows(&mut cfg);
    }
    // until the settings are in place too
    let mut _held = None;
    if want.contains(&Part::Plugins) {
        _held = crate::plugins::service::hold(h, here.list.iter().map(|p| p.name.as_str()));
        aside.take(&h.root.join("plugins"))?;
        unpack(&set.path.join(Part::Plugins.file()), &h.root)?;
        cfg.plugins = old.plugins.clone();
    } else {
        // the files that are there stay the ones in use
        cfg.plugins = here;
    }
    if [Part::Settings, Part::Cloud, Part::Apps, Part::Plugins]
        .iter()
        .any(|p| want.contains(p))
    {
        cfg.replace(h)?;
    }
    Ok(())
}

/// The folder an `outside-N` archive goes back to: its first entry.
fn outside_target(f: &Path) -> Result<Option<PathBuf>> {
    let o = Command::new("tar").arg("-tzf").arg(f).output()?;
    let text = String::from_utf8_lossy(&o.stdout).into_owned();
    Ok(text
        .lines()
        .next()
        .map(|l| Path::new("/").join(l.trim_end_matches('/'))))
}

/// Problems for the health screen.
pub fn problems(h: &Home, cfg: &Config) -> Vec<String> {
    if !cfg.backup.on() {
        return vec![];
    }
    let st = load_state(h);
    let mut v = vec![];
    if !st.error.is_empty() {
        v.push(format!("the last backup failed: {}", st.error));
    }
    if !st.copy_error.is_empty() {
        v.push(format!("no second copy of the backup: {}", st.copy_error));
    }
    for r in cfg.backup.remotes.iter().filter(|r| !r.off) {
        // one that is off at night is no problem as long as it gets its copy later
        if let Some(s) = st.remotes.get(&r.name)
            && !s.error.is_empty()
            && now().saturating_sub(s.ok_at) > 36 * 3600
        {
            v.push(format!("the backup does not reach {}: {}", r.name, s.error));
        }
    }
    v
}
