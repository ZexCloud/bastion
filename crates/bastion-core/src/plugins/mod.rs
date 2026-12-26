//! Plugins: sections of the dashboard that others wrote.
//!
//! Two kinds, one language between them and Bastion (`bastion_plugin::proto`, JSON):
//!
//! * WebAssembly ([`wasm`]), from any programming language, in a sandbox: all it can do is ask, and
//!   [`host`] checks every request against the permissions the user agreed to.
//! * native ([`native`]): a normal program, written with the same Rust crate. It is asked to keep to
//!   its permissions, but nothing can make it.
//!
//! Each lives in `plugins/<id>/`: the file, `data/`, `store.json` and `services.json`.

pub mod bucket;
pub mod host;
pub mod live;
pub mod native;
pub mod perm;
pub mod service;
pub mod wasm;

use crate::{
    config::Config,
    install::{run, sha256_hex},
    paths::{Home, write_private},
    selfupdate::sum_for,
};
use anyhow::{Context, Result, bail};
pub use bastion_plugin::proto::{API, MARK, Manifest};
pub use perm::Perm;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Command,
};

const LARGEST: u64 = 64 << 20;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PluginsConfig {
    #[serde(default)]
    pub list: Vec<Installed>,
    /// lists of plugins besides Bastion's own, see [`bucket`]
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub buckets: Vec<String>,
    /// ports their programs listen on that the router should let through
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open: Vec<Opened>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Opened {
    pub plugin: String,
    pub name: String,
    pub port: u16,
    #[serde(default)]
    pub udp: bool,
}

impl PluginsConfig {
    pub fn get(&self, id: &str) -> Option<&Installed> {
        self.list.iter().find(|p| p.name == id)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    #[default]
    Wasm,
    Native,
}

impl Kind {
    /// By what the file begins with.
    pub fn of(bytes: &[u8]) -> Option<Self> {
        if bytes.starts_with(b"\0asm") {
            Some(Self::Wasm)
        } else if bytes.starts_with(b"\x7fELF") {
            Some(Self::Native)
        } else {
            None
        }
    }
    pub fn title(self) -> &'static str {
        match self {
            Self::Wasm => "sandboxed",
            Self::Native => "native",
        }
    }
    fn file(self) -> &'static str {
        match self {
            Self::Wasm => "plugin.wasm",
            Self::Native => "plugin",
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Installed {
    /// its id
    pub name: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub kind: Kind,
    /// has something to do while the dashboard is closed
    #[serde(default)]
    pub background: bool,
    #[serde(default)]
    pub version: String,
    /// where updates come from
    #[serde(default)]
    pub source: String,
    /// of the file the user agreed to; another one is not run
    #[serde(default)]
    pub sha256: String,
    /// what the user agreed to
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub settings: BTreeMap<String, String>,
}

impl Installed {
    /// The names of its rows on the Ports tab begin with this.
    pub fn row_prefix(id: &str) -> String {
        format!("plugin-{id}--")
    }
    pub fn file(&self, h: &Home) -> PathBuf {
        folder(h, &self.name).join(self.kind.file())
    }
    /// Read the file, if it is still the one that was installed.
    pub fn bytes(&self, h: &Home) -> Result<Vec<u8>> {
        let p = self.file(h);
        if !p.is_file() {
            bail!("its file is missing; install it again (u)");
        }
        if sha256_hex(&p)? != self.sha256 {
            bail!(
                "its file was changed since it was installed, so it is not run; u installs it again"
            );
        }
        Ok(std::fs::read(&p)?)
    }
    pub fn manifest(&self, h: &Home) -> Result<Manifest> {
        manifest(&self.bytes(h)?)
    }
}

pub fn folder(h: &Home, id: &str) -> PathBuf {
    h.root.join("plugins").join(id)
}

pub fn log_path(h: &Home, id: &str) -> PathBuf {
    h.log_dir().join(format!("plugin-{id}.log"))
}

/// One line in the plugin's log, which is kept short.
pub fn log(h: &Home, id: &str, text: &str) {
    use std::io::Write;
    let p = log_path(h, id);
    if std::fs::metadata(&p).is_ok_and(|m| m.len() > 1 << 20) {
        let _ = std::fs::rename(&p, p.with_extension("log.old"));
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(p)
    {
        for l in text.lines() {
            let _ = writeln!(
                f,
                "[{}] {}",
                crate::ddns::now(),
                crate::service::strip_ansi(l)
            );
        }
    }
}

/// The last lines of its log, and of what its programs print.
pub fn tail(h: &Home, id: &str, n: usize) -> Vec<String> {
    let mut v = service::tail(&log_path(h, id), n);
    v.extend(service::logs(h, id, n));
    v
}

pub fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && !s.starts_with('-')
        && !s.ends_with('-')
        && !s.contains("--")
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Text from a plugin that ends up on the screen: one line without control characters.
pub fn clean(s: &str, most: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(most).collect()
}

/// What a plugin's file says about it, without running it.
pub fn manifest(bytes: &[u8]) -> Result<Manifest> {
    let mark = MARK.as_bytes();
    let mut why = None;
    let mut at = 0;
    while let Some(i) = bytes[at..].windows(mark.len()).position(|w| w == mark) {
        at += i + mark.len();
        // the text ends where the JSON does; what follows is anything
        let mut one = serde_json::Deserializer::from_slice(&bytes[at..]).into_iter::<Manifest>();
        match one.next() {
            Some(Ok(m)) => return check(m),
            Some(Err(e)) if bytes.get(at) == Some(&b'{') => why = Some(e),
            _ => {}
        }
    }
    match why {
        Some(e) => bail!("its manifest has a mistake: {e}"),
        None => bail!("this is not a plugin for Bastion (there is no manifest in it)"),
    }
}

fn check(mut m: Manifest) -> Result<Manifest> {
    if !valid_id(&m.id) {
        bail!(
            "its id '{}' must be lowercase letters, digits and -",
            clean(&m.id, 40)
        );
    }
    if m.api == 0 {
        bail!("its manifest does not say which \"api\" it uses ({API} is the current one)");
    }
    if m.api > API {
        bail!("it was made for a newer Bastion: update Bastion first (U)");
    }
    for p in &m.permissions {
        p.parse::<Perm>()?;
    }
    for (i, s) in m.settings.iter().enumerate() {
        if s.key.is_empty() || m.settings[..i].iter().any(|o| o.key == s.key) {
            bail!("its settings need a \"key\" each, all different");
        }
    }
    m.name = clean(&m.name, 18);
    if m.name.is_empty() {
        m.name = m.id.clone();
    }
    m.icon = clean(&m.icon, 1);
    if m.icon.is_empty() {
        m.icon = "◇".into();
    }
    m.version = clean(&m.version, 24);
    m.author = clean(&m.author, 60);
    m.about = clean(&m.about, 160);
    Ok(m)
}

// ------------------------------------------------------------------ getting them

/// A plugin that was fetched and looked at, but not installed.
#[derive(Clone, Debug)]
pub struct Candidate {
    pub manifest: Manifest,
    pub kind: Kind,
    pub source: String,
    pub sha256: String,
    /// compared with a published checksum
    pub checked: bool,
    file: PathBuf,
}

impl Candidate {
    /// Permissions that were not agreed to before.
    pub fn new_permissions(&self, cfg: &Config) -> Vec<String> {
        let had = cfg.plugins.get(&self.manifest.id);
        self.manifest
            .permissions
            .iter()
            .filter(|p| had.is_none_or(|i| !i.permissions.contains(p)))
            .cloned()
            .collect()
    }
    /// Does the user have to agree (again)?
    pub fn must_ask(&self, cfg: &Config) -> bool {
        match cfg.plugins.get(&self.manifest.id) {
            Some(i) => {
                i.source != self.source
                    || i.kind != self.kind
                    || !self.new_permissions(cfg).is_empty()
            }
            None => true,
        }
    }
}

fn curl(url: &str, to: &Path) -> Result<()> {
    run(
        Command::new("curl")
            .args(["-fsSL", "--retry", "2", "--proto", "=https", "--globoff"])
            .args(["--max-filesize", &LARGEST.to_string(), "-o"])
            .arg(to)
            .arg("--url")
            .arg(url),
        "downloading the plugin",
    )
    .map(|_| ())
}

fn arch_names() -> &'static [&'static str] {
    match std::env::consts::ARCH {
        "x86_64" => &["x86_64", "amd64"],
        "aarch64" => &["aarch64", "arm64"],
        _ => &[],
    }
}

/// A plugin among the files of a release: name and URL. WebAssembly first, unless `native`.
fn pick(assets: &serde_json::Value, native: bool, only: &str) -> Result<(String, String)> {
    let all: Vec<(String, String)> = assets
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|a| {
            Some((
                a["name"].as_str()?.to_string(),
                a["browser_download_url"].as_str()?.to_string(),
            ))
        })
        .filter(|(n, _)| only.is_empty() || n.contains(only))
        .collect();
    let wasm: Vec<_> = all.iter().filter(|(n, _)| n.ends_with(".wasm")).collect();
    let nat: Vec<_> = all
        .iter()
        .filter(|(n, _)| {
            let n = n.to_lowercase();
            n.contains("linux")
                && arch_names().iter().any(|a| n.contains(a))
                && [
                    ".sha256", ".sig", ".asc", ".deb", ".rpm", ".zst", ".zip", ".wasm",
                ]
                .iter()
                .all(|e| !n.ends_with(e))
        })
        .collect();
    let found = if !native && !wasm.is_empty() {
        wasm
    } else {
        nat
    };
    match found.as_slice() {
        [] => bail!("its newest release has no plugin for this machine"),
        [one] => Ok((*one).clone()),
        many => {
            let names: Vec<&str> = many.iter().map(|m| m.0.as_str()).collect();
            bail!(
                "there are several: {}. Add which one, like owner/name/{}",
                names.join(", "),
                names[0].trim_end_matches(".wasm")
            )
        }
    }
}

/// The checksum a release publishes for one of its files.
fn published_sum(url: &str, name: &str) -> Option<String> {
    let base = url.rsplit_once('/')?.0;
    let get = |u: String| {
        run(
            Command::new("curl").args(["-fsSL", "--proto", "=https", "--url", &u]),
            "checksum",
        )
        .ok()
    };
    get(format!("{base}/SHA256SUMS"))
        .and_then(|s| sum_for(&s, name))
        .or_else(|| {
            let s = get(format!("{base}/{name}.sha256"))?;
            Some(s.split_whitespace().next()?.to_lowercase())
        })
        .filter(|s| s.len() == 64)
}

/// Get a plugin and look at it. `source` is one of
/// * `bastion:pumpkin`, `owner/name:pumpkin`: one from a bucket, see [`bucket`]
/// * `owner/name` on GitHub, `owner/name/which`, and `#native` at the end for the native one
/// * `https://…/file.wasm`
/// * a file on this machine
pub fn fetch(h: &Home, source: &str) -> Result<Candidate> {
    let source = source
        .trim()
        .trim_start_matches("https://github.com/")
        .trim_end_matches('/');
    if source.is_empty() {
        bail!("say which: its name in a bucket, owner/name on GitHub, an https address or a file");
    }
    let work = h.root.join("build").join("plugin");
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work)?;
    let file = work.join("download");
    let mut checked = false;
    // a file is remembered by its full path
    let mut kept = source.to_string();
    let mut from_release = |url: &str, name: &str| -> Result<()> {
        curl(url, &file)?;
        if let Some(want) = published_sum(url, name) {
            let got = sha256_hex(&file)?;
            if want != got {
                bail!("checksum mismatch for {name}: expected {want}, got {got}");
            }
            checked = true;
        }
        Ok(())
    };
    let listed = bucket::split(source);
    if let Some((from, id)) = listed {
        let l = bucket::load(from)?;
        let Some(e) = l.plugins.iter().find(|e| e.id == id) else {
            bail!("there is no '{}' in {from}", clean(id, 40));
        };
        let (_, f) = e
            .file()
            .with_context(|| format!("{id} is not made for this kind of processor"))?;
        if f.url.starts_with("https://") {
            curl(&f.url, &file)?;
        } else {
            std::fs::copy(&f.url, &file).with_context(|| format!("copying {}", f.url))?;
        }
        let got = sha256_hex(&file)?;
        if !f.sha256.eq_ignore_ascii_case(&got) {
            bail!(
                "the file of {id} is not the one listed: expected {}, got {got}",
                f.sha256
            );
        }
        checked = true;
    } else if source.starts_with("https://") {
        curl(source, &file)?;
    } else if source.contains("://") {
        bail!("only https addresses");
    } else if let Some(p) = local(source) {
        if std::fs::metadata(&p)?.len() > LARGEST {
            bail!("{} is too large for a plugin", p.display());
        }
        std::fs::copy(&p, &file)?;
        kept = p.display().to_string();
    } else {
        let (path, native) = match source.strip_suffix("#native") {
            Some(p) => (p, true),
            None => (source, false),
        };
        let mut parts = path.splitn(3, '/');
        let (owner, name) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        let only = parts.next().unwrap_or("");
        let fine = |s: &str| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        };
        if !fine(owner) || !fine(name) {
            bail!(
                "'{source}' is neither a file here, nor owner/name on GitHub, nor an https address"
            );
        }
        let json = run(
            Command::new("curl").args([
                "-fsSL",
                "-H",
                "Accept: application/vnd.github+json",
                "--url",
                &format!("https://api.github.com/repos/{owner}/{name}/releases?per_page=10"),
            ]),
            "asking GitHub for releases",
        )?;
        let v: serde_json::Value =
            serde_json::from_str(&json).context("GitHub sent unreadable JSON")?;
        let Some(r) = v
            .as_array()
            .into_iter()
            .flatten()
            .find(|r| r["draft"].as_bool() != Some(true))
        else {
            bail!("{owner}/{name} has not published a release yet");
        };
        let (n, url) = pick(&r["assets"], native, only)?;
        from_release(&url, &n)?;
    }
    let mut bytes = std::fs::read(&file)?;
    let mut out = file.clone();
    if bytes.starts_with(&[0x1f, 0x8b]) {
        // an archive: the plugin is the one file in it that has a manifest
        let dir = work.join("out");
        std::fs::create_dir_all(&dir)?;
        run(
            Command::new("tar")
                .arg("xzf")
                .arg(&file)
                .arg("--no-same-owner")
                .arg("-C")
                .arg(&dir),
            "unpacking the plugin",
        )?;
        out = in_archive(&dir).context("there is no plugin in this archive")?;
        bytes = std::fs::read(&out)?;
    }
    let kind = Kind::of(&bytes)
        .context("this is not a plugin: neither WebAssembly (.wasm) nor a Linux program")?;
    let manifest = manifest(&bytes)?;
    if let Some((from, id)) = listed
        && manifest.id != id
    {
        bail!(
            "what {from} lists as {id} is another plugin: {}",
            manifest.id
        );
    }
    if kind == Kind::Native && !for_this_machine(&bytes) {
        bail!("this native plugin was built for another kind of processor");
    }
    if kind == Kind::Wasm {
        wasm::validate(&bytes)?;
    }
    Ok(Candidate {
        manifest,
        kind,
        source: kept,
        sha256: sha256_hex(&out)?,
        checked,
        file: out,
    })
}

fn local(s: &str) -> Option<PathBuf> {
    let p = match s.strip_prefix("~/") {
        Some(r) => PathBuf::from(std::env::var_os("HOME")?).join(r),
        None => PathBuf::from(s),
    };
    p.is_file().then(|| std::path::absolute(&p).unwrap_or(p))
}

fn in_archive(dir: &Path) -> Option<PathBuf> {
    for e in std::fs::read_dir(dir).ok()?.flatten() {
        let t = e.file_type().ok()?;
        if t.is_dir() {
            if let Some(f) = in_archive(&e.path()) {
                return Some(f);
            }
        } else if t.is_file()
            && let Ok(b) = std::fs::read(e.path())
            && Kind::of(&b).is_some()
            && manifest(&b).is_ok()
        {
            return Some(e.path());
        }
    }
    None
}

/// The processor in an ELF file's header.
fn for_this_machine(b: &[u8]) -> bool {
    let want = match std::env::consts::ARCH {
        "x86_64" => 62,
        "aarch64" => 183,
        _ => return true,
    };
    b.get(18..20) == Some(&[want, 0])
}

/// Put it in its place. The user has agreed to its permissions.
pub fn install(h: &Home, cfg: &mut Config, c: &Candidate) -> Result<String> {
    use std::os::unix::fs::PermissionsExt;
    let m = &c.manifest;
    let dir = folder(h, &m.id);
    std::fs::create_dir_all(dir.join("data"))?;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    let to = dir.join(c.kind.file());
    let tmp = dir.join("new");
    std::fs::copy(&c.file, &tmp)?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700))?;
    if sha256_hex(&tmp)? != c.sha256 {
        bail!("the downloaded file changed meanwhile; try again");
    }
    // renamed, since a running program cannot be written to
    std::fs::rename(&tmp, &to)?;
    for k in [Kind::Wasm, Kind::Native] {
        if k != c.kind {
            let _ = std::fs::remove_file(dir.join(k.file()));
        }
    }
    let new = Installed {
        name: m.id.clone(),
        enabled: true,
        kind: c.kind,
        background: m.background > 0 || m.permissions.iter().any(|p| p == "service"),
        version: m.version.clone(),
        source: c.source.clone(),
        sha256: c.sha256.clone(),
        permissions: m.permissions.clone(),
        settings: BTreeMap::new(),
    };
    Ok(match cfg.plugins.list.iter_mut().find(|p| p.name == m.id) {
        Some(old) => {
            let was = std::mem::take(&mut old.version);
            *old = Installed {
                enabled: old.enabled,
                settings: std::mem::take(&mut old.settings),
                ..new
            };
            if was == m.version {
                format!("{} {} installed again", m.name, m.version)
            } else {
                format!("{} updated: {was} → {}", m.name, m.version)
            }
        }
        None => {
            cfg.plugins.list.push(new);
            format!("{} {} installed", m.name, m.version)
        }
    })
}

/// End what it runs, close its addresses, delete it. `data` = also what it kept.
pub fn uninstall(h: &Home, id: &str, data: bool) -> Result<Config> {
    // off first, or the background process starts its programs again right after they ended
    let mut cfg = Config::load(h)?;
    if let Some(p) = cfg.plugins.list.iter_mut().find(|p| p.name == id) {
        p.enabled = false;
        cfg.save(h)?;
    }
    service::stop_all(h, id);
    if data {
        service::delete_logs(h, id);
    }
    // stopping may have taken a while
    let mut cfg = Config::load(h)?;
    let mine = Installed::row_prefix(id);
    let had = cfg.ports.len();
    cfg.ports.retain(|e| !e.name.starts_with(&mine));
    let ports = cfg.plugins.open.len();
    cfg.plugins.open.retain(|o| o.plugin != id);
    let rows = had != cfg.ports.len() || ports != cfg.plugins.open.len();
    let settings = cfg.plugins.get(id).map(|p| p.settings.clone());
    cfg.plugins.list.retain(|p| p.name != id);
    cfg.save(h)?;
    let dir = folder(h, id);
    if data {
        if dir.exists() {
            std::fs::remove_dir_all(&dir)?;
        }
        let _ = std::fs::remove_file(log_path(h, id));
    } else {
        for n in ["plugin", "plugin.wasm", "services.json", "problem"] {
            let _ = std::fs::remove_file(dir.join(n));
        }
        if let Some(s) = settings.filter(|s| !s.is_empty()) {
            write_private(&dir.join("settings.json"), &serde_json::to_string(&s)?)?;
        }
    }
    if rows {
        crate::ports::sync(h, &cfg);
        crate::router::after_change(h, &cfg);
    }
    Ok(cfg)
}

/// Settings left by an earlier installation whose data was kept.
pub fn old_settings(h: &Home, cfg: &mut Config, id: &str) {
    let f = folder(h, id).join("settings.json");
    if let Some(p) = cfg.plugins.list.iter_mut().find(|p| p.name == id)
        && p.settings.is_empty()
        && let Some(s) = std::fs::read_to_string(&f)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
    {
        p.settings = s;
    }
    let _ = std::fs::remove_file(f);
}

/// Switch it on or off, with its programs and addresses.
pub fn switch(h: &Home, id: &str, on: bool) -> Result<String> {
    let mut cfg = Config::load(h)?;
    let Some(p) = cfg.plugins.list.iter_mut().find(|p| p.name == id) else {
        bail!("there is no plugin '{id}'");
    };
    p.enabled = on;
    let mine = Installed::row_prefix(id);
    let mut rows = false;
    for e in cfg.ports.iter_mut().filter(|e| e.name.starts_with(&mine)) {
        rows |= e.enabled != on;
        e.enabled = on;
    }
    rows |= cfg.plugins.open.iter().any(|o| o.plugin == id);
    cfg.save(h)?;
    if on {
        service::keep(h, &cfg);
    } else {
        service::stop_all(h, id);
    }
    if rows {
        crate::ports::sync(h, &cfg);
        crate::router::after_change(h, &cfg);
    }
    Ok(format!("{id} is {}", if on { "on" } else { "off" }))
}

/// For the health screen: what plugins report, and those that cannot run.
pub fn problems(h: &Home, cfg: &Config) -> Vec<String> {
    let mut v = vec![];
    for p in cfg.plugins.list.iter().filter(|p| p.enabled) {
        let f = p.file(h);
        if !f.is_file() {
            v.push(format!(
                "plugin {}: its file is missing (F7, then u)",
                p.name
            ));
        }
        if let Ok(t) = std::fs::read_to_string(folder(h, &p.name).join("problem")) {
            v.push(format!("{}: {}", p.name, clean(&t, 200)));
        }
        v.extend(service::problems(h, &p.name));
    }
    v
}

/// Is there something for the background process?
pub fn has_work(cfg: &Config) -> bool {
    cfg.plugins.list.iter().any(|p| p.enabled && p.background)
}

// ------------------------------------------------------------------ writing one

const TEMPLATE: &str = r##"use bastion_plugin::*;

#[derive(Default)]
struct App {
    count: u32,
}

impl Plugin for App {
    /// Called once, when the section is opened.
    fn start(&mut self) {
        self.count = host::load("count").unwrap_or(0);
    }

    /// What the section looks like now. Called after every key.
    fn view(&mut self, _ui: &Ui) -> View {
        View::new("NAME")
            .with(Block::text(vec![
                "The count is ".into(),
                bold("accent", self.count.to_string()),
            ]))
            .hint("a", "add one")
    }

    fn key(&mut self, key: &str, _ui: &Ui) {
        if key == "a" {
            self.count += 1;
            host::save("count", self.count);
        }
    }
}

// Things it may do are listed under "permissions", for example "net:api.example.org",
// "read:/var/log", "run:systemctl status". The user is asked before it is installed.
plugin!(
    App,
    r#"{
        "id": "ID", "name": "NAME", "icon": "◇", "version": "0.1.0", "api": 2,
        "author": "", "about": "",
        "permissions": []
    }"#
);
"##;

/// Start a new plugin in Rust: a folder that builds.
pub fn scaffold(dir: &Path) -> Result<String> {
    let id = dir
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if !valid_id(&id) {
        bail!("name it with lowercase letters, digits and -, e.g. my-plugin");
    }
    if dir.exists() {
        bail!("{} exists already", dir.display());
    }
    std::fs::create_dir_all(dir.join("src"))?;
    let mut name = id.replace('-', " ");
    name[..1].make_ascii_uppercase();
    std::fs::write(
        dir.join("src/main.rs"),
        TEMPLATE
            .replace("NAME", &name)
            .replace("\"ID\"", &format!("\"{id}\"")),
    )?;
    std::fs::write(
        dir.join("Cargo.toml"),
        format!(
            "[package]\nname = \"{id}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\n# with features = [\"ratatui\"] you can draw everything yourself\nbastion-plugin = {{ git = \"https://github.com/{}\", tag = \"v{}\" }}\n\n[profile.release]\nopt-level = \"s\"\nlto = true\nstrip = true\n",
            crate::selfupdate::REPO,
            crate::selfupdate::current()
        ),
    )?;
    std::fs::write(dir.join(".gitignore"), "/target\n")?;
    Ok(format!(
        "made {0}. In it:\n\n  as WebAssembly (sandboxed, runs on every machine)\n    rustup target add wasm32-unknown-unknown      (once)\n    cargo build --release --target wasm32-unknown-unknown\n    bastion plugin add target/wasm32-unknown-unknown/release/{id}.wasm\n\n  as a native program\n    cargo build --release\n    bastion plugin add target/release/{id}\n\nAfter a change: build again, then u on F7 (or `bastion plugin update {id}`).",
        dir.display()
    ))
}

#[cfg(test)]
mod tests;
