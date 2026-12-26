//! Buckets: one repository that lists many plugins, like Scoop's. All it needs is a `bucket.json`:
//!
//! ```json
//! { "name": "My plugins",
//!   "plugins": [
//!     { "id": "pumpkin", "name": "Minecraft", "version": "0.1.0", "about": "...", "author": "...",
//!       "files": { "x86_64": { "url": "https://...", "sha256": "..." },
//!                  "aarch64": { "url": "https://...", "sha256": "..." } } } ] }
//! ```
//!
//! `any` is the file of a sandboxed plugin. `bastion plugin bucket make` writes all of this.

use super::{Kind, clean, manifest, valid_id};
use crate::{
    config::Config,
    install::{run, sha256_hex},
};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Command,
};

/// Bastion's own, called `bastion` for short.
pub const OWN: &str = "ZexCloud/bastion-plugins";
pub const OWN_NAME: &str = "bastion";
const FILE: &str = "bucket.json";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Bucket {
    pub name: String,
    pub plugins: Vec<Entry>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Entry {
    pub id: String,
    pub name: String,
    pub version: String,
    pub about: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub author: String,
    /// `any` (WebAssembly), `x86_64`, `aarch64`
    pub files: BTreeMap<String, File>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct File {
    pub url: String,
    pub sha256: String,
}

impl Entry {
    /// The one for this machine; the sandboxed one first.
    pub fn file(&self) -> Option<(Kind, &File)> {
        let of = |k: &str| self.files.get(k);
        of("any")
            .map(|f| (Kind::Wasm, f))
            .or_else(|| of(std::env::consts::ARCH).map(|f| (Kind::Native, f)))
    }
}

fn is_repo(s: &str) -> bool {
    let fine = |s: &str| {
        !s.is_empty()
            && !s.starts_with('.')
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    };
    s.split_once('/').is_some_and(|(o, n)| fine(o) && fine(n))
}

/// What the user typed, as it is kept: `owner/name` on GitHub, or where a `bucket.json` is.
pub fn tidy(s: &str) -> Result<String> {
    let s = s.trim().trim_end_matches('/');
    let s = s.strip_prefix("https://github.com/").unwrap_or(s);
    let s = s.strip_suffix(".git").unwrap_or(s);
    if let Some(p) = folder(s) {
        return Ok(p.join(FILE).display().to_string());
    }
    if is_repo(s)
        || s.ends_with(".json") && (s.starts_with("https://") || Path::new(s).is_absolute())
    {
        return Ok(s.into());
    }
    bail!("a bucket is owner/name on GitHub, or an https address or a full path that ends in .json")
}

fn folder(s: &str) -> Option<PathBuf> {
    let p = Path::new(s);
    (p.is_absolute() && p.is_dir()).then(|| p.into())
}

/// `bastion:pumpkin`, `owner/name:pumpkin` → bucket and id.
pub fn split(source: &str) -> Option<(&str, &str)> {
    let (b, id) = source.rsplit_once(':')?;
    (valid_id(id) && (b == OWN_NAME || is_repo(b) || b.ends_with(".json"))).then_some((b, id))
}

/// All of them, Bastion's own first.
pub fn all(cfg: &Config) -> Vec<String> {
    let mut v = vec![OWN_NAME.to_string()];
    v.extend(cfg.plugins.buckets.iter().cloned());
    v
}

pub fn load(which: &str) -> Result<Bucket> {
    // test hook: another place for our own
    let own = std::env::var("BASTION_BUCKET").unwrap_or_else(|_| OWN.into());
    let at = if which == OWN_NAME { &own } else { which };
    let url = if at.starts_with("https://") {
        at.to_string()
    } else if is_repo(at) {
        format!("https://raw.githubusercontent.com/{at}/HEAD/{FILE}")
    } else {
        String::new()
    };
    let text = if url.is_empty() {
        std::fs::read_to_string(at).with_context(|| format!("reading {at}"))?
    } else {
        run(
            Command::new("curl")
                .args([
                    "-fsSL",
                    "--proto",
                    "=https",
                    "--globoff",
                    "--max-time",
                    "20",
                ])
                .args(["--max-filesize", "4194304", "--url", &url]),
            "reading the list",
        )
        .with_context(|| format!("{at} cannot be read (is there a {FILE} in it?)"))?
    };
    let mut b: Bucket =
        serde_json::from_str(&text).with_context(|| format!("the list of {at} has a mistake"))?;
    // only a list on this machine may point to files on this machine
    let dir = url.is_empty().then(|| Path::new(at).parent()).flatten();
    b.plugins.retain_mut(|e| {
        e.files.retain(|_, f| {
            if !f.url.contains("://")
                && let Some(d) = dir
            {
                f.url = d.join(&f.url).display().to_string();
                return true;
            }
            f.url.starts_with("https://")
        });
        e.name = clean(&e.name, 18);
        e.version = clean(&e.version, 24);
        e.about = clean(&e.about, 160);
        e.author = clean(&e.author, 60);
        valid_id(&e.id)
    });
    Ok(b)
}

/// A plugin offered by one of the buckets.
#[derive(Clone, Debug)]
pub struct Offer {
    pub bucket: String,
    pub entry: Entry,
}

impl Offer {
    /// For [`super::fetch`].
    pub fn source(&self) -> String {
        format!("{}:{}", self.bucket, self.entry.id)
    }
}

/// What all buckets offer, and those that could not be read.
pub fn offers(cfg: &Config) -> (Vec<Offer>, Vec<String>) {
    let (mut v, mut bad) = (vec![], vec![]);
    let asked: Vec<_> = all(cfg)
        .into_iter()
        .map(|b| (b.clone(), std::thread::spawn(move || load(&b))))
        .collect();
    for (bucket, t) in asked {
        match t.join() {
            Ok(Ok(l)) => v.extend(l.plugins.into_iter().map(|entry| Offer {
                bucket: bucket.clone(),
                entry,
            })),
            Ok(Err(e)) => bad.push(format!("{e:#}")),
            Err(_) => bad.push(format!("{bucket}: could not be read")),
        }
    }
    (v, bad)
}

/// A plugin by its bare name: the first bucket that has it.
pub fn find(cfg: &Config, id: &str) -> Result<String> {
    let (v, bad) = offers(cfg);
    match v.iter().find(|o| o.entry.id == id) {
        Some(o) => Ok(o.source()),
        None if bad.is_empty() => bail!("no bucket has a plugin called '{}'", clean(id, 40)),
        None => bail!("'{}' was not found; {}", clean(id, 40), bad.join("; ")),
    }
}

/// Write or renew a `bucket.json`: the plugins in `files` are added to it, or replace the ones of the
/// same id. They will be found at `base` + their file names.
pub fn make(list: &Path, base: &str, files: &[PathBuf]) -> Result<Vec<String>> {
    let mut b: Bucket = match std::fs::read_to_string(list) {
        Ok(s) => serde_json::from_str(&s).with_context(|| format!("reading {}", list.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Bucket::default(),
        Err(e) => return Err(e).with_context(|| format!("reading {}", list.display())),
    };
    let mut new: BTreeMap<String, Entry> = BTreeMap::new();
    for f in files {
        let bytes = std::fs::read(f).with_context(|| format!("reading {}", f.display()))?;
        let m = manifest(&bytes).with_context(|| f.display().to_string())?;
        let for_ = match Kind::of(&bytes) {
            Some(Kind::Wasm) => "any",
            Some(Kind::Native) => match bytes.get(18) {
                Some(62) => "x86_64",
                Some(183) => "aarch64",
                _ => bail!("{}: unknown processor", f.display()),
            },
            None => bail!("{} is not a plugin", f.display()),
        };
        let name = f.file_name().unwrap_or_default().to_string_lossy();
        let e = new.entry(m.id.clone()).or_insert_with(|| Entry {
            id: m.id.clone(),
            name: m.name.clone(),
            version: m.version.clone(),
            about: m.about.clone(),
            author: m.author.clone(),
            files: BTreeMap::new(),
        });
        if e.version != m.version {
            bail!("{}: versions {} and {} at once", m.id, e.version, m.version);
        }
        let file = File {
            url: format!("{base}{name}"),
            sha256: sha256_hex(f)?,
        };
        if e.files.insert(for_.into(), file).is_some() {
            bail!("{}: two files for {for_}", m.id);
        }
    }
    let said = new
        .values()
        .map(|e| {
            let on: Vec<&str> = e.files.keys().map(String::as_str).collect();
            format!("{} {} ({})", e.id, e.version, on.join(", "))
        })
        .collect();
    b.plugins.retain(|e| !new.contains_key(&e.id));
    b.plugins.extend(new.into_values());
    b.plugins.sort_by(|a, b| a.id.cmp(&b.id));
    std::fs::write(list, serde_json::to_string_pretty(&b)? + "\n")
        .with_context(|| format!("writing {}", list.display()))?;
    Ok(said)
}
