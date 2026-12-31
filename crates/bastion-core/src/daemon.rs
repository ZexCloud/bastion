//! The background process that keeps long-running chores going when the dashboard is closed:
//! dynamic-DNS updates (and, later, certificate renewal). Started detached with a pidfile,
//! exactly like the services Bastion supervises.

use crate::{
    config::Config,
    paths::Home,
    selfupdate::{Priv, own_exe, uid},
    service::{Service, Status},
};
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
    (!zombie && String::from_utf8_lossy(&cmd).contains("daemon\0run")).then_some(pid)
}

/// Every background process on this folder.
pub fn all(h: &Home) -> Vec<u32> {
    let mut v = crate::procs::daemons(h);
    v.extend(status(h).filter(|p| !v.contains(p)));
    v
}

pub fn start(h: &Home) -> Result<u32> {
    // one that is up to date is fine; what an update left running is replaced
    if let Some(p) = crate::procs::current_daemon(h) {
        return Ok(p);
    }
    stop(h)?;
    h.ensure()?;
    // when there is a service, let systemd run it (that takes root)
    if uid() == 0 && system_unit(h) && systemctl(false, &["restart", UNIT_NAME]).is_ok() {
        for _ in 0..20 {
            if let Some(p) = status(h) {
                return Ok(p);
            }
            std::thread::sleep(std::time::Duration::from_millis(150));
        }
    }
    let exe = own_exe()?;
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
    let me = std::process::id();
    let mut err = None;
    let mut waiting = vec![];
    for pid in all(h).into_iter().filter(|p| *p != me) {
        match kill(Pid::from_raw(pid as i32), Signal::SIGTERM) {
            Ok(()) => waiting.push(pid),
            Err(nix::errno::Errno::ESRCH) => {}
            Err(e) => err = Some(anyhow::anyhow!("process {pid}: {e}")),
        }
    }
    for _ in 0..30 {
        let left = all(h);
        if !waiting.iter().any(|p| left.contains(p)) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    err.map_or(Ok(()), Err)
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
        || cfg.stalwart.ready()
        || cfg.backup.on()
        || crate::plugins::has_work(cfg)
        || cfg.nameserver.home.on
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
            // first the router: what dynamic DNS publishes depends on it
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
            if crate::router::look_due(h, &cfg) {
                let _ = crate::router::look(h);
            }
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
            if let Err(e) = crate::stalwart::sync_visitors(h, &cfg)
                .and_then(|_| crate::stalwart::sync_files(h, &cfg))
                .and_then(|_| crate::mailout::tick(h, &cfg))
            {
                println!("{} stalwart: {e:#}", stamp());
            }
            match crate::homedns::tick(h, &cfg) {
                Ok(Some(m)) => println!("{} dns: {m}", stamp()),
                Ok(None) => {}
                Err(e) => println!("{} dns: {e:#}", stamp()),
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
    // one at a time: two would both renew certificates and fight over the sites' port
    let lock = std::fs::File::create(h.run_dir().join("daemon.lock"))?;
    let mut tries = 0;
    while lock.try_lock().is_err() {
        tries += 1;
        if tries > 20 {
            println!(
                "{} another background process is already at work{}; this one (pid {}) stops",
                stamp(),
                status(h).map_or(String::new(), |p| format!(" (pid {p})")),
                std::process::id()
            );
            // not a failure, or systemd would try again and again
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    // older versions do not know the lock
    let others = crate::procs::daemons(h);
    if !others.is_empty() {
        println!(
            "{} stopping older background processes: {others:?}",
            stamp()
        );
        if let Err(e) = stop(h) {
            println!("{} {e:#}", stamp());
        }
    }
    if let Err(e) = Config::upgrade(h) {
        println!("{} settings: {e:#}", stamp());
    }
    tidy_units(h);
    // own pidfile, so this also works when systemd (not `start`) launched us
    std::fs::write(pid_path(h), std::process::id().to_string())?;
    println!("{} daemon started (pid {})", stamp(), std::process::id());
    let home = h.clone();
    std::thread::spawn(move || serve_sites(&home));
    // on its own, as a large one takes a while
    let home = h.clone();
    std::thread::spawn(move || {
        loop {
            crate::backup::tick(&home);
            std::thread::sleep(std::time::Duration::from_secs(60));
        }
    });
    let home = h.clone();
    std::thread::spawn(move || crate::plugins::live::background(&home));
    // an update may have changed how the proxy's settings are written
    if matches!(Service::Rpxy.status(h), Status::Running(_))
        && let Ok(cfg) = Config::load(h)
        && Service::Rpxy.nothing_to_serve(h, &cfg).is_none()
        && let Err(e) = Service::Rpxy.write_config(h, &cfg)
    {
        println!("{} rpxy: {e:#}", stamp());
    }
    note_boot(h);
    let mut rounds = 0;
    let mut over: Option<Vec<String>> = None;
    loop {
        // After a reboot, or when stopping another copy took them along. Some need a moment, e.g.
        // until the network is there.
        if rounds < 5 {
            rounds += 1;
            bring_back(h);
        }
        tick(h);
        close_expired(h, &mut over);
        std::thread::sleep(std::time::Duration::from_secs(15));
    }
}

pub const UNIT_NAME: &str = "bastion.service";

/// systemd expands % and splits at spaces.
fn unit_arg(p: &std::path::Path) -> String {
    let s = p.display().to_string().replace('%', "%%");
    if s.contains(char::is_whitespace) {
        format!("\"{s}\"")
    } else {
        s
    }
}

/// The systemd unit text for running the background process. `system` = who it runs as (name or number) in a
/// unit for the whole machine; `None` = a unit of the user's own.
pub fn unit_text(h: &Home, exe: &std::path::Path, system: Option<&str>) -> String {
    let log = log_path(h).display().to_string().replace('%', "%%");
    // Not network-online.target: on some machines waiting for that takes minutes. Everything here
    // tries again by itself until the network is there.
    format!(
        "[Unit]\nDescription=Bastion background process (sites, dynamic DNS, certificate renewal)\nAfter=network.target\n\n[Service]\n{}ExecStart={} --home {} daemon run\nRestart=on-failure\nRestartSec=10\n# the proxies it starts are meant to outlive it\nKillMode=process\nStandardOutput=append:{log}\nStandardError=append:{log}\n\n[Install]\nWantedBy={}\n",
        system.map_or(String::new(), |u| format!("User={u}\n")),
        unit_arg(exe),
        unit_arg(&h.root),
        if system.is_some() {
            "multi-user.target"
        } else {
            "default.target"
        }
    )
}

pub fn has_systemd() -> bool {
    std::path::Path::new("/run/systemd/system").exists()
}

/// Test hook: another folder than /etc/systemd/system.
fn unit_dir() -> PathBuf {
    std::env::var_os("BASTION_UNIT_DIR").map_or("/etc/systemd/system".into(), PathBuf::from)
}

fn systemctl(user: bool, args: &[&str]) -> Result<()> {
    let mut c = std::process::Command::new("systemctl");
    if user {
        c.arg("--user");
        if std::env::var_os("XDG_RUNTIME_DIR").is_none() {
            c.env("XDG_RUNTIME_DIR", format!("/run/user/{}", uid()));
        }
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

/// Install and start the unit. `system` = for the whole machine: starts at boot without anyone
/// logging in, runs as the owner of Bastion's folder, and needs root once (`how`).
pub fn install_unit(h: &Home, system: bool, how: Priv) -> Result<String> {
    use std::os::unix::fs::{MetadataExt, chown};
    if system && crate::helper::active() {
        return crate::helper::ask(crate::helper::Job::Service, how);
    }
    if !has_systemd() {
        bail!(
            "this machine does not use systemd: have its own boot scripts run `bastion daemon start`"
        );
    }
    h.ensure()?;
    let exe = own_exe()?;
    let me = uid();
    let owner = std::fs::metadata(&h.root)?;
    if system
        && me == 0
        && owner.uid() == 0
        && let Some(u) = std::env::var("SUDO_USER").ok().filter(|u| u != "root")
    {
        bail!(
            "{} is root's own Bastion folder, not {u}'s. Run this without sudo (it asks for the password by itself), or name the folder with --home",
            h.root.display()
        );
    }
    // systemd would create the log as root
    let log = log_path(h);
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log)
        .with_context(|| format!("opening {}", log.display()))?;
    if me == 0 {
        chown(&log, Some(owner.uid()), Some(owner.gid()))?;
    }
    if !system {
        if system_unit(h) {
            return Ok(
                "nothing to do: the service for the whole machine already starts it at boot".into(),
            );
        }
        let dir = PathBuf::from(std::env::var("HOME").context("HOME is not set")?)
            .join(".config/systemd/user");
        std::fs::create_dir_all(&dir)
            .and_then(|_| std::fs::write(dir.join(UNIT_NAME), unit_text(h, &exe, None)))
            .with_context(|| format!("writing {}", dir.display()))?;
        // a detached copy would fight the unit over the pidfile
        stop(h)?;
        systemctl(true, &["daemon-reload"])?;
        systemctl(true, &["enable", "--now", UNIT_NAME])?;
        return Ok("installed as a user service. To start at boot without logging in, run once: sudo loginctl enable-linger $USER".into());
    }
    let unit = h.run_dir().join(UNIT_NAME);
    std::fs::write(&unit, unit_text(h, &exe, Some(&owner.uid().to_string())))?;
    let was_running = status(h).is_some();
    let up: Vec<Service> = Service::ALL
        .into_iter()
        .filter(|s| matches!(s.status(h), Status::Running(_)))
        .collect();
    // it would start a second one
    remove_user_unit(h);
    stop(h)?;
    let args: Vec<std::ffi::OsString> = vec![
        "sh".into(),
        "-c".into(),
        r#"set -e; install -m 0644 "$1" "$2"; systemctl daemon-reload; systemctl enable "$3"; systemctl restart "$3""#.into(),
        "bastion-service".into(),
        unit.into(),
        unit_dir().join(UNIT_NAME).into(),
        UNIT_NAME.into(),
    ];
    if let Err(e) = crate::selfupdate::sudo_run(&args, how) {
        if was_running && me == owner.uid() {
            let _ = start(h);
        }
        return Err(e.context("installing the service"));
    }
    // systemd says "started" before the program had a chance to fail
    let mut active = false;
    for _ in 0..20 {
        std::thread::sleep(std::time::Duration::from_millis(250));
        active = status(h).is_some() && systemctl(false, &["is-active", UNIT_NAME]).is_ok();
        if active {
            break;
        }
    }
    if !active {
        bail!(
            "the service is installed but does not run: {}",
            tail_log(h, 3).join(" · ")
        );
    }
    // an older user unit may take the proxies it had started down with it
    std::thread::sleep(std::time::Duration::from_millis(500));
    if me == owner.uid()
        && let Ok(cfg) = Config::load(h)
    {
        for s in up {
            if s.status(h) == Status::Stopped {
                s.start(h, &cfg)?;
            }
        }
        let down = crate::ports::resume(h, &cfg);
        if !down.is_empty() {
            bail!("the service runs, but: {}", down.join(" · "));
        }
    }
    Ok("done: Bastion now starts at every boot (service is active)".into())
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

/// Will it come back after a reboot? A user unit only does when "linger" is on.
pub fn unit_enabled() -> bool {
    let enabled = |m: &str| {
        std::process::Command::new("systemctl")
            .args([m, "is-enabled", "--quiet", UNIT_NAME])
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    };
    let linger = || {
        std::env::var("USER").is_ok_and(|u| {
            std::path::Path::new("/var/lib/systemd/linger")
                .join(u)
                .exists()
        })
    };
    enabled("--system") || linger() && enabled("--user")
}

/// Older versions left pidfiles of services that were stopped on purpose. Forget those the first
/// time; from then on such a file means "should be running".
fn note_boot(h: &Home) {
    let note = h.run_dir().join("boot-id");
    if !note.exists() {
        Service::ALL
            .into_iter()
            .filter(|s| s.lost(h))
            .for_each(|s| s.forget(h));
    }
    let id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default();
    let _ = std::fs::write(note, id);
}

/// Start again what was running and is not any more.
fn bring_back(h: &Home) {
    let Ok(cfg) = Config::load(h) else { return };
    for p in crate::ports::resume(h, &cfg) {
        println!("{} starting again: {p}", stamp());
    }
    for s in Service::ALL.into_iter().filter(|s| s.lost(h)) {
        match s.start(h, &cfg) {
            Ok(_) => println!("{} {} started again", stamp(), s.id()),
            Err(e) => println!("{} starting {} again: {e:#}", stamp(), s.id()),
        }
    }
}

/// Is this a unit Bastion wrote for this folder?
fn is_ours(h: &Home, unit: &std::path::Path) -> bool {
    std::fs::read_to_string(unit).is_ok_and(|t| {
        t.contains("Description=Bastion background process")
            && t.contains(&format!("--home {} ", unit_arg(&h.root)))
    })
}

/// Is the service for the whole machine installed and switched on, for this folder?
fn system_unit(h: &Home) -> bool {
    let d = unit_dir();
    is_ours(h, &d.join(UNIT_NAME)) && d.join("multi-user.target.wants").join(UNIT_NAME).exists()
}

/// The owner's own unit for this folder, if there is one.
fn user_unit(h: &Home) -> Option<PathBuf> {
    let owner = crate::procs::owner(h)?;
    let home = std::env::var_os("HOME")
        .filter(|_| owner == uid())
        .map(PathBuf::from)
        .or_else(|| crate::procs::home_dir(owner))?;
    let p = home.join(".config/systemd/user").join(UNIT_NAME);
    is_ours(h, &p).then_some(p)
}

/// Take away the owner's own unit without stopping what it runs. Works without a login session,
/// where `systemctl --user` does not.
fn remove_user_unit(h: &Home) -> bool {
    let Some(p) = user_unit(h) else { return false };
    if let Some(d) = p.parent() {
        let _ = std::fs::remove_file(d.join("default.target.wants").join(UNIT_NAME));
    }
    let gone = std::fs::remove_file(&p).is_ok();
    let _ = systemctl(true, &["daemon-reload"]);
    gone
}

/// Two units start two background processes, and an old one may hold up the boot.
fn tidy_units(h: &Home) {
    if !system_unit(h) {
        return;
    }
    if remove_user_unit(h) {
        println!(
            "{} removed the older user service: the one for the whole machine is enough",
            stamp()
        );
    }
    // the file is root's
    if uid() == 0
        && let (Some(owner), Ok(exe)) = (crate::procs::owner(h), own_exe())
    {
        let p = unit_dir().join(UNIT_NAME);
        let new = unit_text(h, &exe, Some(&owner.to_string()));
        if std::fs::read_to_string(&p).is_ok_and(|old| old != new)
            && std::fs::write(&p, new).is_ok()
        {
            let _ = systemctl(false, &["daemon-reload"]);
            println!("{} renewed the service file", stamp());
        }
    }
}
