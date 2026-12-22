//! Other running copies of Bastion that use the same folder.

use crate::paths::Home;
use std::{
    os::unix::{ffi::OsStringExt, fs::MetadataExt},
    path::PathBuf,
};

struct Proc {
    pid: u32,
    args: Vec<String>,
    /// its program file was replaced or removed since it started
    outdated: bool,
}

/// Bastion processes on folder `h`, without this one. Only those we may inspect.
fn all(h: &Home) -> Vec<Proc> {
    let own = std::fs::canonicalize(&h.root).unwrap_or_else(|_| h.root.clone());
    std::fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let pid: u32 = e.file_name().to_str()?.parse().ok()?;
            if pid == std::process::id() {
                return None;
            }
            let exe = std::fs::read_link(e.path().join("exe")).ok()?;
            let exe = exe.to_string_lossy();
            let (file, outdated) = match exe.strip_suffix(" (deleted)") {
                Some(f) => (f, true),
                None => (&*exe, false),
            };
            let name = file.rsplit('/').next()?;
            // an update moves the new file over "bastion", or first to a name next to it
            if !name.starts_with("bastion") && !name.starts_with("bst") {
                return None;
            }
            let raw = std::fs::read(e.path().join("cmdline")).ok()?;
            let args: Vec<String> = raw
                .split(|b| *b == 0)
                .skip(1)
                .filter(|a| !a.is_empty())
                .map(|a| String::from_utf8_lossy(a).into_owned())
                .collect();
            let root = home_of(pid, &args)?;
            (std::fs::canonicalize(&root).unwrap_or(root) == own).then_some(Proc {
                pid,
                args,
                outdated,
            })
        })
        .collect()
}

/// The folder a Bastion process works on, found the way it does itself.
fn home_of(pid: u32, args: &[String]) -> Option<PathBuf> {
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--home" {
            return it.next().map(PathBuf::from);
        }
        if let Some(p) = a.strip_prefix("--home=") {
            return Some(p.into());
        }
    }
    let env = std::fs::read(format!("/proc/{pid}/environ")).ok()?;
    let var = |k: &str| {
        env.split(|b| *b == 0)
            .find_map(|v| v.strip_prefix(k.as_bytes())?.strip_prefix(b"="))
            .map(|v| PathBuf::from(std::ffi::OsString::from_vec(v.to_vec())))
    };
    var("BASTION_HOME").or_else(|| var("HOME").map(|h| h.join(".bastion")))
}

fn is_daemon(args: &[String]) -> bool {
    args.windows(2).any(|w| w[0] == "daemon" && w[1] == "run")
}

/// Background processes, without this process.
pub fn daemons(h: &Home) -> Vec<u32> {
    all(h)
        .into_iter()
        .filter(|p| is_daemon(&p.args))
        .map(|p| p.pid)
        .collect()
}

/// A background process running the installed version.
pub fn current_daemon(h: &Home) -> Option<u32> {
    all(h)
        .into_iter()
        .find(|p| is_daemon(&p.args) && !p.outdated)
        .map(|p| p.pid)
}

pub struct Window {
    pub pid: u32,
    pub outdated: bool,
}

/// Other open dashboards: started with nothing but, at most, a folder.
pub fn windows(h: &Home) -> Vec<Window> {
    let plain = |a: &[String]| match a {
        [] => true,
        [one] => one.starts_with("--home="),
        [flag, _] => flag == "--home",
        _ => false,
    };
    all(h)
        .into_iter()
        .filter(|p| plain(&p.args))
        .map(|p| Window {
            pid: p.pid,
            outdated: p.outdated,
        })
        .collect()
}

/// The home folder of a user by number, from /etc/passwd.
pub fn home_dir(uid: u32) -> Option<PathBuf> {
    std::fs::read_to_string("/etc/passwd")
        .ok()?
        .lines()
        .find_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.get(2)?.parse() == Ok(uid)).then(|| f.get(5).map(PathBuf::from))?
        })
}

/// Who owns Bastion's folder.
pub fn owner(h: &Home) -> Option<u32> {
    std::fs::metadata(&h.root).ok().map(|m| m.uid())
}
