//! Programs a plugin keeps running. Written down in `plugins/<id>/services.json`; the background
//! process starts them after a reboot and when they end.

use super::{folder, log_path, valid_id};
use crate::{
    config::Config,
    ddns::now,
    paths::{Home, write_private},
};
use anyhow::{Context, Result, bail};
use nix::{
    sys::signal::{Signal, killpg},
    unistd::Pid,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    process::{Command, Stdio},
    time::Duration,
};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Spec {
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<String>,
}

/// What was started last, in `run/`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct State {
    pid: u32,
    /// when the process began, in the kernel's count: numbers are used again
    began: u64,
    spec: Spec,
    at: u64,
    /// ended soon after the start, so many times in a row
    fails: u32,
}

fn list_file(h: &Home, id: &str) -> PathBuf {
    folder(h, id).join("services.json")
}
fn state_file(h: &Home, id: &str, name: &str) -> PathBuf {
    h.run_dir().join(format!("plugin-{id}--{name}.json"))
}

fn load(h: &Home, id: &str) -> BTreeMap<String, Spec> {
    std::fs::read_to_string(list_file(h, id))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn state(h: &Home, id: &str, name: &str) -> State {
    std::fs::read_to_string(state_file(h, id, name))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

/// Start time of a living process.
fn began(pid: u32) -> Option<u64> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let mut w = s.rsplit(") ").next()?.split_whitespace();
    (w.next()? != "Z").then_some(())?;
    w.nth(18)?.parse().ok()
}

fn alive(s: &State) -> bool {
    s.pid != 0 && began(s.pid) == Some(s.began)
}

pub fn running(h: &Home, id: &str, name: &str) -> Option<u32> {
    let s = state(h, id, name);
    alive(&s).then_some(s.pid)
}

fn lock(h: &Home) -> Result<std::fs::File> {
    let f = std::fs::File::create(h.run_dir().join("plugin-services.lock"))?;
    f.lock()?;
    Ok(f)
}

fn start(h: &Home, id: &str, name: &str, spec: &Spec, fails: u32) -> Result<()> {
    use std::os::unix::process::CommandExt;
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path(h, id))?;
    let mut c = Command::new(&spec.program);
    for e in &spec.env {
        if let Some((k, v)) = e.split_once('=') {
            c.env(k, v);
        }
    }
    let mut child = c
        .args(&spec.args)
        .current_dir(folder(h, id).join("data"))
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        .process_group(0) // outlives us
        .spawn()
        .with_context(|| format!("starting {}", spec.program))?;
    let pid = child.id();
    let s = State {
        pid,
        began: began(pid).unwrap_or(0),
        spec: spec.clone(),
        at: now(),
        fails,
    };
    std::thread::spawn(move || child.wait());
    write_private(&state_file(h, id, name), &serde_json::to_string(&s)?)
}

fn end(h: &Home, id: &str, name: &str) {
    let s = state(h, id, name);
    if alive(&s) {
        let g = Pid::from_raw(s.pid as i32);
        let _ = killpg(g, Signal::SIGTERM);
        for _ in 0..50 {
            if !alive(&s) {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if alive(&s) {
            let _ = killpg(g, Signal::SIGKILL);
        }
    }
    let _ = std::fs::remove_file(state_file(h, id, name));
}

pub fn set(h: &Home, id: &str, name: &str, spec: Spec) -> Result<()> {
    if !valid_id(name) {
        bail!("the name must be lowercase letters, digits and -");
    }
    if spec
        .env
        .iter()
        .any(|e| e.contains('\0') || e.starts_with('=') || !e.contains('='))
    {
        bail!("env is a list of NAME=value");
    }
    {
        let _l = lock(h)?;
        let mut all = load(h, id);
        if all.len() >= 16 && !all.contains_key(name) {
            bail!("a plugin can keep at most 16 programs running");
        }
        all.insert(name.into(), spec.clone());
        write_private(&list_file(h, id), &serde_json::to_string_pretty(&all)?)?;
        let s = state(h, id, name);
        if !(alive(&s) && s.spec == spec) {
            end(h, id, name);
            start(h, id, name, &spec, 0)?;
        }
    }
    // somebody has to look after it
    crate::daemon::start(h).map(|_| ())
}

pub fn unset(h: &Home, id: &str, name: &str) -> Result<()> {
    let _l = lock(h)?;
    let mut all = load(h, id);
    if all.remove(name).is_some() {
        end(h, id, name);
        write_private(&list_file(h, id), &serde_json::to_string_pretty(&all)?)?;
    }
    Ok(())
}

/// End them, without forgetting which there are.
pub fn stop_all(h: &Home, id: &str) {
    if let Ok(_l) = lock(h) {
        for n in load(h, id).keys() {
            end(h, id, n);
        }
    }
}

/// Start what should run and does not.
pub fn keep(h: &Home, cfg: &Config) {
    for p in cfg.plugins.list.iter().filter(|p| p.enabled) {
        if load(h, &p.name).is_empty() {
            continue;
        }
        let Ok(_l) = lock(h) else { return };
        // switched off or removed while we waited for the lock?
        if !Config::load(h).is_ok_and(|c| c.plugins.get(&p.name).is_some_and(|p| p.enabled)) {
            continue;
        }
        for (n, spec) in &load(h, &p.name) {
            let s = state(h, &p.name, n);
            if alive(&s) {
                continue;
            }
            // one that ends again and again is started less and less often
            let ran = now().saturating_sub(s.at);
            let fails = if s.at == 0 || ran > 600 {
                0
            } else {
                s.fails + 1
            };
            if s.at != 0 && ran < (5u64 << s.fails.min(6)) {
                continue;
            }
            if let Err(e) = start(h, &p.name, n, spec, fails) {
                super::log(h, &p.name, &format!("{n}: {e:#}"));
                let s = State {
                    at: now(),
                    fails,
                    spec: spec.clone(),
                    ..Default::default()
                };
                let _ = write_private(
                    &state_file(h, &p.name, n),
                    &serde_json::to_string(&s).unwrap_or_default(),
                );
            }
        }
    }
}

pub fn problems(h: &Home, id: &str) -> Vec<String> {
    load(h, id)
        .keys()
        .filter(|n| state(h, id, n).fails >= 3)
        .map(|n| format!("{id}: its program '{n}' keeps ending; l on F7 shows its log"))
        .collect()
}
