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

/// How the new files get into a folder that may belong to root.
#[derive(Clone)]
pub enum Priv {
    /// write them ourselves
    Direct,
    /// `sudo -S`, with the password fed through stdin (never on a command line)
    Password(zeroize::Zeroizing<String>),
    /// plain `sudo`, which asks on the terminal (command line use)
    Tty,
    /// `sudo -n`: works when sudo needs no password
    NoPrompt,
}

/// What it takes to replace the installed program.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Access {
    /// we can write the folder
    Direct,
    /// sudo works without a password
    Passwordless,
    /// sudo will want a password
    NeedsPassword,
    /// the folder is not ours and there is no sudo
    NoSudo,
}

fn install_dir() -> Result<std::path::PathBuf> {
    let exe = std::fs::canonicalize(own_exe()?)?;
    Ok(exe
        .parent()
        .context("cannot find where Bastion is installed")?
        .to_path_buf())
}

fn sudo_ok(args: &[&str]) -> bool {
    Command::new("sudo")
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

pub fn access() -> Access {
    let Ok(dir) = install_dir() else {
        return Access::Direct;
    };
    let probe = dir.join(format!(".bastion-write-test-{}", std::process::id()));
    if std::fs::File::create(&probe).is_ok() {
        let _ = std::fs::remove_file(&probe);
        return Access::Direct;
    }
    sudo_state()
}

/// What running something as root would take.
pub fn sudo_state() -> Access {
    if uid() == 0 {
        return Access::Direct;
    }
    if let Some(a) = crate::helper::access() {
        return a;
    }
    // a service account has no password to ask for
    if crate::account::inside() || Command::new("sudo").arg("-V").output().is_err() {
        return Access::NoSudo;
    }
    if sudo_ok(&["-n", "true"]) {
        Access::Passwordless
    } else {
        Access::NeedsPassword
    }
}

/// The same, for later: that sudo remembers a password just now does not count.
pub(crate) fn sudo_state_lasting() -> Access {
    match sudo_state() {
        Access::Passwordless if !sudo_ok(&["-k", "-n", "true"]) => Access::NeedsPassword,
        a => a,
    }
}

/// Is this the user's sudo password? (Also starts sudo's own short "remember me" window.)
pub fn check_password(pw: &str) -> Result<()> {
    use std::io::Write;
    if crate::helper::active() {
        let p = Priv::Password(pw.to_string().into());
        return crate::helper::ask(crate::helper::Job::Check, p).map(|_| ());
    }
    let mut c = Command::new("sudo")
        .args(["-S", "-p", "", "-v"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .context("could not start sudo")?;
    if let Some(mut i) = c.stdin.take() {
        let _ = writeln!(i, "{pw}");
    }
    if c.wait()?.success() {
        Ok(())
    } else {
        bail!("that did not work: wrong password, or this account may not use sudo")
    }
}

/// Download, verify and swap in the new program(s). Returns what happened.
pub fn apply(h: &Home, u: &Update, how: Priv) -> Result<String> {
    if crate::helper::active() {
        let job = crate::helper::Job::Update { tag: u.tag.clone() };
        return crate::helper::ask(job, how);
    }
    let work = h.root.join("build").join("bastion-self");
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work)?;
    let names = swap(&work, u, how)?;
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
        "updated {} to {} (checksum ok): {}{extra}. R restarts the dashboard, and everything else if you like",
        u.current,
        u.tag,
        names.join(", ")
    ))
}

/// Download into `work`, verify, and put in place. Returns the names of what was replaced.
pub(crate) fn swap(work: &std::path::Path, u: &Update, how: Priv) -> Result<Vec<String>> {
    use std::os::unix::fs::PermissionsExt;
    let dir = install_dir()?;
    let exe = std::fs::canonicalize(own_exe()?)?;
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
    // (new file, where it goes)
    let mut files: Vec<(std::path::PathBuf, std::path::PathBuf)> = vec![];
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
        files.push((src, dir.join(n)));
    }
    match how {
        Priv::Direct => {
            for (src, dest) in &files {
                let tmp = dest.with_file_name(format!(
                    ".{}.update",
                    dest.file_name().unwrap_or_default().to_string_lossy()
                ));
                let put = (|| -> std::io::Result<()> {
                    std::fs::copy(src, &tmp)?;
                    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
                    std::fs::rename(&tmp, dest)
                })();
                if let Err(e) = put {
                    let _ = std::fs::remove_file(&tmp);
                    bail!("cannot write {}: {e}", dest.display());
                }
            }
        }
        how => sudo_install(&files, how)?,
    }
    Ok(names)
}

/// One sudo call that copies every file next to its destination and renames it into place.
/// The paths are passed as arguments to a fixed script, never spliced into it.
fn sudo_install(files: &[(std::path::PathBuf, std::path::PathBuf)], how: Priv) -> Result<()> {
    let mut args: Vec<std::ffi::OsString> = [
        "sh",
        "-c",
        r#"set -e; while [ "$#" -gt 1 ]; do install -m 0755 "$1" "$2.update" && mv -f "$2.update" "$2"; shift 2; done"#,
        "bastion-update",
    ]
    .map(Into::into)
    .into();
    for (s, d) in files {
        args.push(s.into());
        args.push(d.into());
    }
    sudo_run(&args, how).context("installing with sudo failed")
}

/// Run one command as root.
pub fn sudo_run(args: &[std::ffi::OsString], how: Priv) -> Result<()> {
    use std::io::Write;
    if crate::helper::active() {
        bail!("this cannot be done as root from the dashboard");
    }
    if uid() == 0 {
        let o = Command::new(&args[0]).args(&args[1..]).output()?;
        if !o.status.success() {
            let why = String::from_utf8_lossy(&o.stderr).trim().to_string();
            bail!("{why} ({})", o.status);
        }
        return Ok(());
    }
    let mut c = Command::new("sudo");
    match &how {
        Priv::Password(_) => {
            c.args(["-S", "-p", ""]);
        }
        Priv::NoPrompt => {
            c.arg("-n");
        }
        _ => {}
    }
    c.arg("--").args(args);
    if matches!(how, Priv::Password(_)) {
        c.stdin(std::process::Stdio::piped());
    } else if !matches!(how, Priv::Tty) {
        c.stdin(std::process::Stdio::null());
    }
    c.stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped());
    if matches!(how, Priv::Tty) {
        c.stderr(std::process::Stdio::inherit());
    }
    let mut child = c.spawn().context("could not start sudo")?;
    if let Priv::Password(p) = &how
        && let Some(mut i) = child.stdin.take()
    {
        let _ = writeln!(i, "{}", p.as_str());
    }
    let o = child.wait_with_output()?;
    if !o.status.success() {
        let why = String::from_utf8_lossy(&o.stderr).trim().to_string();
        if why.is_empty() {
            bail!("it did not work ({})", o.status);
        }
        if [
            "is not allowed to",
            "not in the sudoers",
            "may not run sudo",
        ]
        .iter()
        .any(|w| why.contains(w))
        {
            bail!("your user may not use sudo on this machine: an administrator has to do this");
        }
        bail!("{why}");
    }
    Ok(())
}

/// Who runs this program (0 = root).
pub fn uid() -> u32 {
    nix::unistd::geteuid().as_raw()
}

/// The path of this program. After an update the running one is gone from the disk, and Linux then
/// adds " (deleted)"; the new one is at the same place.
pub fn own_exe() -> Result<std::path::PathBuf> {
    let p = std::env::current_exe().context("finding my own executable")?;
    let s = p.to_string_lossy();
    Ok(match s.strip_suffix(" (deleted)") {
        Some(s) if !p.exists() => s.into(),
        _ => p,
    })
}
