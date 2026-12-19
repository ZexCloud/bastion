//! Bastion updating itself from its GitHub releases.
//!
//! Only stable releases by default; pre-releases when `update.prereleases` is on (or asked for once).
//! The archive is checked against the release's `SHA256SUMS` before anything is replaced, and the
//! running program is swapped by renaming a new file over it, so a running dashboard is not disturbed.

use crate::{
    install::{Asset, find_file, pick_asset, run, sha256_hex},
    paths::Home,
};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::process::Command;

pub const REPO: &str = "ZexCloud/bastion";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct UpdateConfig {
    /// Also offer pre-releases.
    #[serde(default)]
    pub prereleases: bool,
}

#[derive(Clone, Debug)]
pub struct Update {
    pub current: String,
    pub tag: String,
    pub asset: String,
    pub url: String,
    pub sums_url: String,
    pub newer: bool,
}

/// `v0.9.1-rc1` -> [0, 9, 1]
fn parts(v: &str) -> Vec<u64> {
    v.trim()
        .trim_start_matches('v')
        .split(['-', '+'])
        .next()
        .unwrap_or("")
        .split('.')
        .map(|p| p.parse().unwrap_or(0))
        .collect()
}

pub fn is_newer(candidate: &str, current: &str) -> bool {
    let (a, b) = (parts(candidate), parts(current));
    let n = a.len().max(b.len());
    for i in 0..n {
        let (x, y) = (
            a.get(i).copied().unwrap_or(0),
            b.get(i).copied().unwrap_or(0),
        );
        if x != y {
            return x > y;
        }
    }
    false
}

/// The line for `name` in a `sha256sum` style file.
pub fn sum_for(sums: &str, name: &str) -> Option<String> {
    sums.lines().find_map(|l| {
        let (h, f) = l.split_once(char::is_whitespace)?;
        (f.trim().trim_start_matches('*') == name).then(|| h.to_lowercase())
    })
}

fn sums_url(a: &Asset) -> String {
    match a.url.rsplit_once('/') {
        Some((base, _)) => format!("{base}/SHA256SUMS"),
        None => String::new(),
    }
}

/// Pick from a GitHub releases listing. Split out so it can be tested.
pub fn choose(
    releases: &serde_json::Value,
    arch: &str,
    current: &str,
    pre: bool,
) -> Option<Update> {
    let a = pick_asset(releases, arch, "bastion", pre)?;
    Some(Update {
        current: current.to_string(),
        newer: is_newer(&a.tag, current),
        sums_url: sums_url(&a),
        tag: a.tag,
        asset: a.name,
        url: a.url,
    })
}

pub fn current() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Ask GitHub which release is newest. `Ok(None)` = nothing published for this CPU.
pub fn check(prereleases: bool) -> Result<Option<Update>> {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x86_64",
        "aarch64" => "aarch64",
        a => bail!("no prebuilt Bastion for {a}; build it from source"),
    };
    let url = format!("https://api.github.com/repos/{REPO}/releases?per_page=20");
    let json = run(
        Command::new("curl").args(["-fsSL", "-H", "Accept: application/vnd.github+json", &url]),
        "asking GitHub for releases",
    )?;
    let v: serde_json::Value =
        serde_json::from_str(&json).context("GitHub sent unreadable JSON")?;
    let found = choose(&v, arch, current(), prereleases);
    if found.is_none() && !prereleases {
        if let Some(p) = choose(&v, arch, current(), true) {
            bail!(
                "no stable release yet; the newest pre-release is {}. Turn pre-releases on (U in the dashboard, or `bastion update --prereleases on`) to use it",
                p.tag
            );
        }
    }
    Ok(found)
}

/// Download, verify and swap in the new program(s). Returns what happened.
pub fn apply(h: &Home, u: &Update) -> Result<String> {
    use std::os::unix::fs::PermissionsExt;
    let exe = std::fs::canonicalize(std::env::current_exe()?)?;
    let dir = exe
        .parent()
        .context("cannot find where Bastion is installed")?
        .to_path_buf();
    let work = h.root.join("build").join("bastion-self");
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work)?;
    let archive = work.join("archive");
    run(
        Command::new("curl")
            .args(["-fsSL", "--retry", "3", "-o"])
            .arg(&archive)
            .arg(&u.url),
        "downloading the release",
    )?;
    let sums = run(
        Command::new("curl").args(["-fsSL", &u.sums_url]),
        "downloading SHA256SUMS",
    )?;
    let Some(want) = sum_for(&sums, &u.asset) else {
        bail!("SHA256SUMS has no entry for {}; not installing", u.asset);
    };
    let got = sha256_hex(&archive)?;
    if want != got {
        bail!(
            "checksum mismatch for {}: expected {want}, got {got}; not installing",
            u.asset
        );
    }
    let out = work.join("out");
    std::fs::create_dir_all(&out)?;
    run(
        Command::new("tar")
            .arg("xf")
            .arg(&archive)
            .arg("-C")
            .arg(&out),
        "unpacking the release",
    )?;
    // the running program, plus its sibling (bastion / bst) when that lives next to it
    let me = exe
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut names = vec![me.clone()];
    for n in ["bastion", "bst"] {
        if n != me && dir.join(n).is_file() {
            names.push(n.to_string());
        }
    }
    let mut done = vec![];
    for n in &names {
        // a renamed copy (e.g. bastion-old) is replaced by the `bastion` program
        let src_name = if matches!(n.as_str(), "bastion" | "bst") {
            n.as_str()
        } else {
            "bastion"
        };
        let Some(src) = find_file(&out, src_name) else {
            bail!("{} does not contain '{src_name}'", u.asset);
        };
        let tmp = dir.join(format!(".{n}.update"));
        let put = (|| -> std::io::Result<()> {
            std::fs::copy(&src, &tmp)?;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
            std::fs::rename(&tmp, dir.join(n))
        })();
        if let Err(e) = put {
            let _ = std::fs::remove_file(&tmp);
            bail!(
                "cannot write {}: {e}. If Bastion came from pacman or apt, update it the same way \
                 (or run this as root); otherwise check the folder's permissions",
                dir.join(n).display()
            );
        }
        done.push(n.clone());
    }
    let _ = std::fs::remove_dir_all(&work);
    // the background process runs the old code until it is restarted
    let mut extra = String::new();
    if crate::daemon::status(h).is_some() {
        let _ = crate::daemon::stop(h);
        extra = match crate::daemon::start(h) {
            Ok(_) => " · background process restarted".into(),
            Err(e) => format!(" · could not restart the background process: {e:#}"),
        };
    }
    Ok(format!(
        "updated {} to {} (checksum ok): {}{extra}. Restart the dashboard to use it; services keep running",
        u.current,
        u.tag,
        done.join(", ")
    ))
}
