//! With a service account, the dashboard may not become root, and must not be able to: whatever it
//! hosts runs as the same user. So the command the person typed stays open as *them* and does the
//! few jobs that need root, with the password the dashboard asked for. It takes only the jobs
//! below, no commands, and only from the dashboard it started itself.

use crate::{
    account::{self, Account},
    selfupdate::{self, Access, Priv},
};
use anyhow::{Context, Result, bail};
use nix::sys::{
    signal::{SigSet, Signal},
    socket::{getsockopt, sockopt::PeerCredentials},
};
use serde::{Deserialize, Serialize};
use std::{
    ffi::OsString,
    io::{BufRead, BufReader, Write},
    os::unix::{
        fs::{DirBuilderExt, PermissionsExt},
        net::{UnixListener, UnixStream},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::Command,
    sync::{Mutex, OnceLock},
    time::Duration,
};

#[derive(Debug, Serialize, Deserialize)]
pub enum Job {
    /// is the password right?
    Check,
    /// let these programs in Bastion's folder use low ports
    Ports(Vec<PathBuf>),
    Docker,
    /// repair the service that starts Bastion at boot
    Service,
    /// install this release of Bastion
    Update {
        tag: String,
    },
    /// a WireGuard tunnel: up | down | sync
    Tunnel {
        action: String,
        name: String,
        conf: String,
    },
    /// who may open Bastion
    Allow {
        name: String,
        on: bool,
    },
}

#[derive(Serialize, Deserialize)]
struct Ask {
    job: Job,
    password: Option<zeroize::Zeroizing<String>>,
}

type Answer = std::result::Result<String, String>;

// ---------------------------------------------------------------- the dashboard's side

struct Link {
    access: Access,
    line: Mutex<BufReader<UnixStream>>,
}

static LINK: OnceLock<Link> = OnceLock::new();

pub fn active() -> bool {
    LINK.get().is_some()
}

/// What the person's sudo wants, if there is a helper.
pub fn access() -> Option<Access> {
    LINK.get().map(|l| l.access)
}

pub fn connect(socket: &Path) -> Result<()> {
    let s = UnixStream::connect(socket).context("reaching the command that started this")?;
    let mut r = BufReader::new(s);
    let mut l = String::new();
    r.read_line(&mut l)?;
    let access = serde_json::from_str(&l).context("the command that started this went away")?;
    let _ = LINK.set(Link {
        access,
        line: Mutex::new(r),
    });
    Ok(())
}

/// Have a job done as root.
pub fn ask(job: Job, how: Priv) -> Result<String> {
    let l = LINK.get().context("no way to become root from here")?;
    let password = match how {
        Priv::Password(p) => Some(p),
        // on the command line
        Priv::Tty if l.access == Access::NeedsPassword => Some(ask_tty()?),
        _ => None,
    };
    let Ok(mut line) = l.line.try_lock() else {
        bail!("another job is still running, try again in a moment");
    };
    let mut text = zeroize::Zeroizing::new(serde_json::to_string(&Ask { job, password })?);
    text.push('\n');
    line.get_mut().write_all(text.as_bytes())?;
    let mut back = String::new();
    line.read_line(&mut back)?;
    let a: Answer =
        serde_json::from_str(&back).context("the command that started this went away")?;
    a.map_err(anyhow::Error::msg)
}

/// Ask for the sudo password without showing it.
fn ask_tty() -> Result<zeroize::Zeroizing<String>> {
    use nix::sys::termios::{LocalFlags, SetArg, tcgetattr, tcsetattr};
    let mut tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .context("this needs your sudo password: run it in a terminal")?;
    write!(tty, "sudo password for this job: ")?;
    let old = tcgetattr(&tty)?;
    let mut quiet = old.clone();
    quiet.local_flags.remove(LocalFlags::ECHO);
    tcsetattr(&tty, SetArg::TCSAFLUSH, &quiet)?;
    let mut pw = zeroize::Zeroizing::new(String::new());
    let got = BufReader::new(&tty).read_line(&mut pw);
    tcsetattr(&tty, SetArg::TCSAFLUSH, &old)?;
    writeln!(tty)?;
    got?;
    let n = pw.trim_end_matches(['\n', '\r']).len();
    pw.truncate(n);
    Ok(pw)
}

// ---------------------------------------------------------------- the person's side

/// Removes the socket's folder, whatever happens.
struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn private_dir(mode: u32) -> Result<Dir> {
    use rand_core::RngCore;
    let mut b = [0u8; 12];
    rand_core::OsRng.fill_bytes(&mut b);
    let name: String = b.iter().map(|b| format!("{b:02x}")).collect();
    let d = std::env::temp_dir().join(format!("bastion-{name}"));
    // fails when it is there already
    std::fs::DirBuilder::new()
        .mode(mode)
        .create(&d)
        .with_context(|| format!("creating {}", d.display()))?;
    Ok(Dir(d))
}

/// Run Bastion as the service account, and do its root jobs until it ends.
pub fn host(acc: &Account, there: u32, args: &[OsString]) -> Result<i32> {
    let dir = private_dir(0o711)?;
    let place = dir.0.clone();
    let sock = dir.0.join("s");
    let listener = UnixListener::bind(&sock)?;
    // who connects is checked below
    std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o666))?;
    std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o711))?;
    listener.set_nonblocking(true)?;

    let mut c = if selfupdate::uid() == 0 {
        let mut c = Command::new("setpriv");
        c.arg(format!("--reuid={}", account::NAME))
            .arg(format!("--regid={}", account::NAME))
            .args(["--init-groups", "--"])
            .env("HOME", &acc.home)
            .env("USER", account::NAME)
            .env("LOGNAME", account::NAME)
            .env_remove("XDG_RUNTIME_DIR")
            .env_remove("SUDO_USER");
        c
    } else {
        let mut c = Command::new("sudo");
        c.args(["-n", "-H", "-u", account::NAME, "--"]);
        c
    };
    let mut flag = OsString::from("--helper=");
    flag.push(&sock);
    c.arg(&acc.exe).arg(flag).args(args);
    if args.is_empty() {
        // it may not be able to read the folder we are in
        c.current_dir("/");
    }
    let access = selfupdate::sudo_state_lasting();
    let mut child = c
        .spawn()
        .context("starting Bastion as its service account")?;
    let pid = child.id();
    // Ctrl-C is for the program in front, which may need us to the end
    let mut keep = SigSet::empty();
    keep.add(Signal::SIGINT);
    keep.add(Signal::SIGQUIT);
    let _ = keep.thread_block();
    let a = acc.clone();
    std::thread::spawn(move || {
        while let Some(s) = next(&listener) {
            if from_child(&s, there, pid) {
                // the only one
                drop(listener);
                drop(dir);
                let _ = serve(s, &a, access);
                return;
            }
        }
    });
    let st = child.wait();
    // it may have ended before it connected
    let _ = std::fs::remove_dir_all(place);
    let st = st?;
    let code = st.code().unwrap_or(1);
    if code == account::AGAIN {
        let _ = keep.thread_unblock();
        let e = Command::new(selfupdate::own_exe()?).args(args).exec();
        bail!("could not open the new Bastion: {e}");
    }
    Ok(code)
}

fn next(l: &UnixListener) -> Option<UnixStream> {
    // it connects right after starting
    for _ in 0..3000 {
        match l.accept() {
            Ok((s, _)) => {
                s.set_nonblocking(false).ok()?;
                return Some(s);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10))
            }
            Err(_) => return None,
        }
    }
    None
}

/// The service account's, and started by us (through sudo)?
fn from_child(s: &UnixStream, there: u32, child: u32) -> bool {
    let Ok(c) = getsockopt(s, PeerCredentials) else {
        return false;
    };
    let mut p = c.pid() as u32;
    let mut ours = false;
    for _ in 0..6 {
        if p == child {
            ours = true;
            break;
        }
        let Some(up) = std::fs::read_to_string(format!("/proc/{p}/stat"))
            .ok()
            .and_then(|t| t.rsplit(") ").next()?.split(' ').nth(1)?.parse().ok())
        else {
            break;
        };
        p = up;
    }
    ours && c.uid() == there
}

fn serve(s: UnixStream, acc: &Account, access: Access) -> Result<()> {
    let mut out = s.try_clone()?;
    writeln!(out, "{}", serde_json::to_string(&access)?)?;
    let mut r = BufReader::new(s);
    loop {
        let mut l = zeroize::Zeroizing::new(String::new());
        if r.read_line(&mut l)? == 0 {
            return Ok(());
        }
        let a: Answer = serde_json::from_str::<Ask>(&l)
            .map_err(anyhow::Error::from)
            .and_then(|q| {
                let how = match q.password {
                    Some(p) => Priv::Password(p),
                    None => Priv::NoPrompt,
                };
                run(acc, q.job, how)
            })
            .map_err(|e| format!("{e:#}"));
        writeln!(out, "{}", serde_json::to_string(&a)?)?;
    }
}

/// Nothing in a job is trusted: it may come from a service that was broken into.
fn run(acc: &Account, job: Job, how: Priv) -> Result<String> {
    match job {
        Job::Check => {
            if let Priv::Password(p) = &how {
                selfupdate::check_password(p)?;
            }
            Ok(String::new())
        }
        Job::Ports(files) => {
            if let Some(f) = files.iter().find(|f| !inside(&acc.home, f)) {
                bail!("{} is not one of Bastion's programs", f.display());
            }
            crate::ports::allow_low(&files, how)
        }
        Job::Docker => {
            let m = crate::engine::install_docker_for(account::NAME, how.clone())?;
            // it gets the new group only when started anew
            account::restart_service(how)?;
            Ok(m)
        }
        Job::Service => account::install(None, how),
        Job::Update { tag } => {
            // looked up again here, and kept where the service account cannot reach it
            if let Priv::Password(p) = &how {
                selfupdate::check_password(p)?;
            }
            // without a stable release, looking for one is an error
            let u = [true, false]
                .into_iter()
                .filter_map(|pre| selfupdate::check(pre).ok()?)
                .find(|u| u.tag == tag)
                .with_context(|| {
                    format!("{tag} was not found on GitHub, or is not the newest release any more")
                })?;
            let work = private_dir(0o700)?;
            let names = selfupdate::swap(&work.0, &u, how.clone())?;
            account::restart_service(how)?;
            Ok(format!(
                "updated {} to {} (checksum ok): {} · background process restarted. R opens the new dashboard",
                u.current,
                u.tag,
                names.join(", ")
            ))
        }
        Job::Tunnel { action, name, conf } => crate::wg::tunnel(&action, &name, &conf, how),
        Job::Allow { name, on } => account::allow(&name, on, how),
    }
}

fn inside(home: &Path, f: &Path) -> bool {
    f.starts_with(home)
        && f.components()
            .all(|c| !matches!(c, std::path::Component::ParentDir))
}

/// A folder only this user can read, for a file root is to pick up.
pub(crate) fn with_file<T>(
    name: &str,
    text: &str,
    f: impl FnOnce(&Path) -> Result<T>,
) -> Result<T> {
    let d = private_dir(0o700)?;
    let p = d.0.join(name);
    crate::paths::write_private(&p, text)?;
    f(&p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_programs_in_the_folder() {
        let h = Path::new("/var/lib/bastion");
        assert!(inside(h, Path::new("/var/lib/bastion/bin/rpxy")));
        assert!(!inside(h, Path::new("/var/lib/bastion/../../bin/sh")));
        assert!(!inside(h, Path::new("/usr/bin/python3")));
        assert!(!inside(h, Path::new("/var/lib/bastion-other/x")));
    }

    #[test]
    fn strangers_are_not_our_child() {
        let (a, _b) = UnixStream::pair().unwrap();
        let me = selfupdate::uid();
        assert!(from_child(&a, me, std::process::id()));
        assert!(!from_child(&a, me + 1, std::process::id()));
        assert!(!from_child(&a, me, u32::MAX));
    }

    #[test]
    fn jobs_travel() {
        let q = Ask {
            job: Job::Allow {
                name: "ann".into(),
                on: true,
            },
            password: Some(zeroize::Zeroizing::new("p w\n\"".into())),
        };
        let t = serde_json::to_string(&q).unwrap();
        assert!(!t.contains('\n'));
        let b: Ask = serde_json::from_str(&t).unwrap();
        assert_eq!(b.password.unwrap().as_str(), "p w\n\"");
    }
}
