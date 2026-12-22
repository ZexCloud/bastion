//! The background process that keeps long-running chores going when the dashboard is closed:
//! dynamic-DNS updates (and, later, certificate renewal). Started detached with a pidfile,
//! exactly like the services Bastion supervises.

use crate::{config::Config, paths::Home};
use anyhow::{Context, Result, bail};
use std::path::PathBuf;

fn pid_path(h: &Home) -> PathBuf {
    h.run_dir().join("daemon.pid")
}
pub fn log_path(h: &Home) -> PathBuf {
    h.log_dir().join("daemon.log")
}

pub fn status(h: &Home) -> Option<u32> {
    let pid: u32 = std::fs::read_to_string(pid_path(h))
        .ok()?
        .trim()
        .parse()
        .ok()?;
    let cmd = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    let zombie = stat.rsplit(") ").next().is_some_and(|r| r.starts_with('Z'));
    (!zombie && String::from_utf8_lossy(&cmd).contains("daemon")).then_some(pid)
}

pub fn start(h: &Home) -> Result<u32> {
    if let Some(p) = status(h) {
        return Ok(p);
    }
    h.ensure()?;
    let exe = std::env::current_exe().context("finding my own executable")?;
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path(h))?;
    use std::os::unix::process::CommandExt;
    let mut child = std::process::Command::new(exe)
        .arg("--home")
        .arg(&h.root)
        .args(["daemon", "run"])
        .stdin(std::process::Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        .process_group(0)
        .spawn()
        .context("starting the background process")?;
    let pid = child.id();
    std::fs::write(pid_path(h), pid.to_string())?;
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    std::thread::sleep(std::time::Duration::from_millis(300));
    if status(h).is_none() {
        bail!(
            "the background process exited at once; see {}",
            log_path(h).display()
        );
    }
    Ok(pid)
}

pub fn stop(h: &Home) -> Result<()> {
    use nix::{
        sys::signal::{Signal, kill},
        unistd::Pid,
    };
    if let Some(pid) = status(h) {
        kill(Pid::from_raw(pid as i32), Signal::SIGTERM)?;
        for _ in 0..30 {
            std::thread::sleep(std::time::Duration::from_millis(100));
            if status(h).is_none() {
                break;
            }
        }
    }
    Ok(())
}

pub fn tail_log(h: &Home, n: usize) -> Vec<String> {
    let s = std::fs::read_to_string(log_path(h)).unwrap_or_default();
    let lines: Vec<String> = s.lines().map(String::from).collect();
    lines[lines.len().saturating_sub(n)..].to_vec()
}

/// True when there is anything for the daemon to do.
pub fn has_work(cfg: &Config) -> bool {
    cfg.ddns.entries.iter().any(|e| e.enabled)
        || cfg.certs.iter().any(|c| c.enabled)
        || crate::sites::has_sites(cfg)
        // routers forget what they were asked
        || cfg.router.on()
        // something has to close them when their time is over
        || cfg.ports.iter().any(|e| e.active() && e.until != 0)
}

fn stamp() -> String {
    let s = crate::ddns::now();
    format!("[{}]", s)
}

/// One pass over everything that is due: dynamic-DNS updates and certificate renewals.
/// Safe to call from a timer: a lock makes concurrent passes (timer + daemon) skip each other.
pub fn tick(h: &Home) {
    h.ensure().ok();
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(h.run_dir().join("tick.lock"));
    let Ok(lock) = lock else { return };
    if lock.try_lock().is_err() {
        return;
    }
    match Config::load(h) {
        Ok(cfg) => {
            let mut state = crate::ddns::load_state(h);
            for e in cfg.ddns.entries.iter().filter(|e| e.enabled) {
                let due = state.get(&e.name).is_none_or(|s| {
                    let wait = if s.ok {
                        cfg.ddns.interval_secs
                    } else {
                        60.min(cfg.ddns.interval_secs)
                    };
                    crate::ddns::now().saturating_sub(s.tried) >= wait
                });
                if due {
                    let before = state.get(&e.name).map(|s| (s.ok, s.message.clone()));
                    let s = crate::ddns::run_entry(h, &cfg, e, false, &mut state);
                    // log only changes, not every "unchanged"
                    if before != Some((s.ok, s.message.clone())) {
                        println!(
                            "{} ddns {}: {} {}",
                            stamp(),
                            e.name,
                            if s.ok { "ok" } else { "FAILED" },
                            s.message
                        );
                    }
                }
            }
            if crate::router::due(h, &cfg) {
                let before = crate::router::load_state(h);
                match crate::router::sync(h) {
                    // only news
                    Ok(s) if s.rows != before.rows || s.message != before.message => {
                        for r in &s.rows {
                            println!("{} router {} ({}): {}", stamp(), r.key, r.name, r.text);
                        }
                        if !s.message.is_empty() {
                            println!("{} router: {}", stamp(), s.message);
                        }
                    }
                    Ok(_) => {}
                    Err(e) => println!("{} router: {e:#}", stamp()),
                }
            }
            let mut issued = false;
            for c in cfg.certs.iter().filter(|c| c.enabled) {
                if crate::acme::due(h, c, crate::ddns::now()) {
                    println!("{} cert {}: requesting from {}", stamp(), c.name, c.ca);
                    let m = crate::acme::issue_and_record(h, &cfg, c, &mut |_| {});
                    println!(
                        "{} cert {}: {} {}",
                        stamp(),
                        c.name,
                        if m.ok { "ok" } else { "FAILED" },
                        m.message
                    );
                    issued |= m.ok;
                }
            }
            // switch the sites that were waiting for a certificate to HTTPS
            // (read again: requesting takes a while, and the settings may have changed meanwhile)
            if issued
                && let Ok(cfg) = Config::load(h)
                && !(cfg.ports.is_empty() && cfg.proxy.apps.is_empty())
            {
                for l in crate::ports::sync(h, &cfg).1 {
                    println!("{} ports: {l}", stamp());
                }
            }
        }
        Err(e) => println!("{} cannot read the config: {e:#}", stamp()),
    }
}

/// Host the sites as soon as there are any; on its own thread, so a slow certificate request never
/// keeps a page waiting.
fn serve_sites(h: &Home) {
    let mut last = String::new();
    loop {
        if let Ok(cfg) = Config::load(h)
            && crate::sites::has_sites(&cfg)
            && let Err(e) = crate::sites::run(h, cfg.sites.port)
        {
            let e = format!("{e:#}");
            if e != last {
                println!("{} sites: FAILED {e}", stamp());
                last = e;
            }
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

/// Close rows whose time ran out since the last look.
fn close_expired(h: &Home, over: &mut Option<Vec<String>>) {
    let Ok(cfg) = Config::load(h) else { return };
    let now: Vec<String> = cfg
        .ports
        .iter()
        .filter(|e| e.enabled && e.expired())
        .map(|e| e.name.clone())
        .collect();
    // `None` = just started: something may have ended while nobody was watching
    let news = over
        .as_ref()
        .map_or(!now.is_empty(), |o| now.iter().any(|n| !o.contains(n)));
    if news {
        for l in crate::ports::sync(h, &cfg).1 {
            println!("{} time is over: {l}", stamp());
        }
    }
    *over = Some(now);
}

/// Blocks forever. Re-reads bastion.toml every round so dashboard changes apply at once.
pub fn run(h: &Home) -> Result<()> {
    h.ensure()?;
    // own pidfile, so this also works when systemd (not `start`) launched us
    std::fs::write(pid_path(h), std::process::id().to_string())?;
    println!("{} daemon started (pid {})", stamp(), std::process::id());
    let home = h.clone();
    std::thread::spawn(move || serve_sites(&home));
    let mut over: Option<Vec<String>> = None;
    loop {
        tick(h);
        close_expired(h, &mut over);
        std::thread::sleep(std::time::Duration::from_secs(15));
    }
}

pub const UNIT_NAME: &str = "bastion.service";

/// The systemd unit text for running the background process.
pub fn unit_text(h: &Home, exe: &std::path::Path, system: bool) -> String {
    format!(
        "[Unit]\nDescription=Bastion background process (dynamic DNS, certificate renewal)\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nExecStart={} --home {} daemon run\nRestart=on-failure\nRestartSec=10\nStandardOutput=append:{}\nStandardError=append:{}\n\n[Install]\nWantedBy={}\n",
        exe.display(),
        h.root.display(),
        log_path(h).display(),
        log_path(h).display(),
        if system {
            "multi-user.target"
        } else {
            "default.target"
        }
    )
}

fn systemctl(user: bool, args: &[&str]) -> Result<()> {
    let mut c = std::process::Command::new("systemctl");
    if user {
        c.arg("--user");
    }
    let o = c
        .args(args)
        .output()
        .context("running systemctl (is this a systemd machine?)")?;
    if !o.status.success() {
        bail!(
            "systemctl {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&o.stderr).trim()
        );
    }
    Ok(())
}

/// Install and start the unit. `system` = /etc/systemd/system (needs root), otherwise a user unit.
pub fn install_unit(h: &Home, system: bool) -> Result<String> {
    let exe = std::env::current_exe().context("finding my own executable")?;
    let dir = if system {
        PathBuf::from("/etc/systemd/system")
    } else {
        PathBuf::from(std::env::var("HOME").context("HOME is not set")?)
            .join(".config/systemd/user")
    };
    std::fs::create_dir_all(&dir)
        .and_then(|_| std::fs::write(dir.join(UNIT_NAME), unit_text(h, &exe, system)))
        .with_context(|| {
            if system {
                format!("writing {} (run as root, e.g. with sudo)", dir.display())
            } else {
                format!("writing {}", dir.display())
            }
        })?;
    // a detached copy would fight the unit over the pidfile
    stop(h)?;
    systemctl(!system, &["daemon-reload"])?;
    systemctl(!system, &["enable", "--now", UNIT_NAME])?;
    Ok(if system {
        "installed: starts at boot".to_string()
    } else {
        "installed as a user service. To start at boot without logging in, run once: sudo loginctl enable-linger $USER".to_string()
    })
}

pub fn uninstall_unit(system: bool) -> Result<()> {
    let _ = systemctl(!system, &["disable", "--now", UNIT_NAME]);
    let path = if system {
        PathBuf::from("/etc/systemd/system").join(UNIT_NAME)
    } else {
        PathBuf::from(std::env::var("HOME").unwrap_or_default())
            .join(".config/systemd/user")
            .join(UNIT_NAME)
    };
    let _ = std::fs::remove_file(path);
    let _ = systemctl(!system, &["daemon-reload"]);
    Ok(())
}

/// Is the unit enabled (user or system)? Used to tell the user whether it survives reboots.
pub fn unit_enabled() -> bool {
    ["--user", "--system"].iter().any(|m| {
        std::process::Command::new("systemctl")
            .args([m, "is-enabled", "--quiet", UNIT_NAME])
            .status()
            .is_ok_and(|s| s.success())
    })
}
