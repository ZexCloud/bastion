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
    cfg.ddns.entries.iter().any(|e| e.enabled) || cfg.certs.iter().any(|c| c.enabled)
}

fn stamp() -> String {
    let s = crate::ddns::now();
    format!("[{}]", s)
}

/// Blocks forever. Re-reads bastion.toml every round so dashboard changes apply at once.
pub fn run(h: &Home) -> Result<()> {
    println!("{} daemon started (pid {})", stamp(), std::process::id());
    loop {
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
            }
            Err(e) => println!("{} cannot read the config: {e:#}", stamp()),
        }
        if let Ok(cfg) = Config::load(h) {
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
                    if m.ok {
                        // rpxy hot-reloads cert files; nothing else to do
                    }
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_secs(15));
    }
}
