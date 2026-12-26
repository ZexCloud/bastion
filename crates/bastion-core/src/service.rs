//! Supervision of the external daemons Bastion drives (rpxy, rpxy-l4).
//! They are started detached with a pidfile, so closing the dashboard leaves
//! the server running: the server stays headless, the TUI is just a remote control.

use crate::{config::Config, paths::Home};
use anyhow::{Context, Result, bail};
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Service {
    Rpxy,
    RpxyL4,
    Hickory,
    Girust,
    Stalwart,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Running(u32),
    Stopped,
}

impl Service {
    pub const ALL: [Service; 5] = [
        Service::Rpxy,
        Service::RpxyL4,
        Service::Hickory,
        Service::Girust,
        Service::Stalwart,
    ];

    pub fn id(self) -> &'static str {
        match self {
            Self::Rpxy => "rpxy",
            Self::RpxyL4 => "rpxy-l4",
            Self::Hickory => "hickory-dns",
            Self::Girust => "girust",
            Self::Stalwart => "stalwart",
        }
    }
    pub fn title(self) -> &'static str {
        match self {
            Self::Rpxy => "HTTP(S) proxy",
            Self::RpxyL4 => "L4 proxy",
            Self::Hickory => "DNS server",
            Self::Girust => "Git host",
            Self::Stalwart => "Mail & Cloud",
        }
    }
    /// rpxy and rpxy-l4 watch their config file; the others must be restarted.
    pub fn hot_reloads(self) -> bool {
        matches!(self, Self::Rpxy | Self::RpxyL4)
    }
    /// GitHub `owner/name` of the project.
    pub fn repo(self) -> &'static str {
        match self {
            Self::Rpxy => "junkurihara/rust-rpxy",
            Self::RpxyL4 => "junkurihara/rust-rpxy-l4",
            Self::Hickory => "hickory-dns/hickory-dns",
            Self::Girust => "ZexCloud/girust",
            Self::Stalwart => "stalwartlabs/stalwart",
        }
    }
    /// Cargo package to build for the `-git` variant.
    pub fn package(self) -> &'static str {
        self.id()
    }
    /// girust is still in pre-release; the third-party daemons are only fetched from stable releases.
    pub fn allow_prerelease(self) -> bool {
        self == Self::Girust
    }
    pub fn version_path(self, h: &Home) -> PathBuf {
        h.bin_dir().join(format!("{}.version", self.id()))
    }
    /// Where the installed copy came from, e.g. "release 0.14.1" or "git 1a2b3c4 (built here)".
    pub fn installed_from(self, h: &Home) -> Option<String> {
        std::fs::read_to_string(self.version_path(h))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    pub fn config_path(self, h: &Home) -> PathBuf {
        h.run_dir().join(format!("{}.toml", self.id()))
    }
    pub fn log_path(self, h: &Home) -> PathBuf {
        h.log_dir().join(format!("{}.log", self.id()))
    }
    fn pid_path(self, h: &Home) -> PathBuf {
        h.run_dir().join(format!("{}.pid", self.id()))
    }

    /// Our own copy first, then anything on PATH.
    pub fn binary(self, h: &Home) -> Option<PathBuf> {
        let own = h.bin_dir().join(self.id());
        if own.is_file() {
            return Some(own);
        }
        // one found elsewhere may be another version, in use for something else
        if self == Self::Stalwart {
            return None;
        }
        std::env::var_os("PATH").and_then(|p| {
            std::env::split_paths(&p)
                .map(|d| d.join(self.id()))
                .find(|c| c.is_file())
        })
    }

    /// Started, and neither stopped by us nor alive: it died, or the machine was restarted.
    pub fn lost(self, h: &Home) -> bool {
        self.pid_path(h).exists() && self.status(h) == Status::Stopped
    }

    pub fn forget(self, h: &Home) {
        let _ = std::fs::remove_file(self.pid_path(h));
    }

    pub fn status(self, h: &Home) -> Status {
        let Ok(s) = std::fs::read_to_string(self.pid_path(h)) else {
            return Status::Stopped;
        };
        let Ok(pid) = s.trim().parse::<u32>() else {
            return Status::Stopped;
        };
        let cmd = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        let zombie = stat.rsplit(") ").next().is_some_and(|r| r.starts_with('Z'));
        if !zombie && String::from_utf8_lossy(&cmd).contains(self.id()) {
            Status::Running(pid)
        } else {
            Status::Stopped
        }
    }

    /// Seconds the process has been alive.
    pub fn uptime(self, h: &Home) -> Option<u64> {
        let Status::Running(pid) = self.status(h) else {
            return None;
        };
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let start_ticks: u64 = stat
            .rsplit(") ")
            .next()?
            .split_whitespace()
            .nth(19)?
            .parse()
            .ok()?;
        let up: f64 = std::fs::read_to_string("/proc/uptime")
            .ok()?
            .split_whitespace()
            .next()?
            .parse()
            .ok()?;
        Some((up as u64).saturating_sub(start_ticks / 100))
    }

    /// Write the generated config. The daemons hot-reload it, so a running
    /// service picks changes up with no restart.
    pub fn write_config(self, h: &Home, cfg: &Config) -> Result<PathBuf> {
        h.ensure()?;
        let (errs, body) = match self {
            Self::Rpxy => {
                let px = crate::ports::effective_proxy(h, cfg);
                (
                    px.validate(),
                    px.render_for(h, cfg.l4.front.then_some(cfg.l4.rpxy_port)),
                )
            }
            Self::RpxyL4 => {
                let l4 = crate::ports::effective_l4(h, cfg);
                let mut errs = l4.validate();
                if cfg.l4.front && cfg.l4.rpxy_port == cfg.proxy.listen_port_tls {
                    errs.push(format!(
                        "the HTTP proxy's internal port ({}) must differ from the public HTTPS port",
                        cfg.l4.rpxy_port
                    ));
                }
                (
                    errs,
                    l4.render(cfg.l4.front.then_some(cfg.proxy.listen_port_tls)),
                )
            }
            Self::Hickory => (
                cfg.nameserver.validate(),
                cfg.nameserver.render(&h.zone_dir()),
            ),
            Self::Girust => (cfg.girust.validate(), cfg.girust.render(h, cfg)),
            Self::Stalwart => (vec![], crate::stalwart::StalwartConfig::render(h)),
        };
        if !errs.is_empty() {
            bail!("{}", errs.join("; "));
        }
        if self == Self::Hickory {
            let keep: Vec<String> = cfg.nameserver.zones.iter().map(|z| z.file_name()).collect();
            if let Ok(rd) = std::fs::read_dir(h.zone_dir()) {
                for e in rd.flatten() {
                    let n = e.file_name().to_string_lossy().into_owned();
                    if n.ends_with(".zone") && !keep.contains(&n) {
                        let _ = std::fs::remove_file(e.path());
                    }
                }
            }
            for z in &cfg.nameserver.zones {
                std::fs::write(h.zone_dir().join(z.file_name()), z.render())?;
            }
        }
        let p = self.config_path(h);
        std::fs::write(&p, body).with_context(|| format!("writing {}", p.display()))?;
        Ok(p)
    }

    /// These programs exit at once when their config has no entries, so say what to do instead.
    pub fn nothing_to_serve(self, h: &Home, cfg: &Config) -> Option<&'static str> {
        match self {
            Self::Rpxy if crate::ports::effective_proxy(h, cfg).apps.is_empty() => Some(
                "rpxy needs at least one site to serve. Add one on the HTTP proxy tab (press a) or a web entry on the Ports tab, then start it.",
            ),
            Self::RpxyL4
                if crate::ports::effective_l4(h, cfg).routes.is_empty() && !cfg.l4.front =>
            {
                Some(
                    "rpxy-l4 needs at least one route. Add one on the L4 proxy tab (press n), then start it.",
                )
            }
            Self::Stalwart if !cfg.stalwart.ready() => {
                Some("Stalwart is not set up yet: press n on the Mail & Cloud screen.")
            }
            _ => None,
        }
    }

    pub fn start(self, h: &Home, cfg: &Config) -> Result<u32> {
        if let Status::Running(p) = self.status(h) {
            return Ok(p);
        }
        let Some(bin) = self.binary(h) else {
            bail!(
                "{} is not installed. Press i on this screen to download it.",
                self.id()
            )
        };
        if let Some(why) = self.nothing_to_serve(h, cfg) {
            bail!("{why}");
        }
        let conf = self.write_config(h, cfg)?;
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.log_path(h))?;
        use std::os::unix::process::CommandExt;
        let mut cmd = std::process::Command::new(bin);
        if self == Self::Girust {
            std::fs::create_dir_all(cfg.girust.data_path(h))?;
            cmd.arg("serve");
        }
        if self == Self::Hickory {
            // otherwise it writes down every name anybody looks up
            cmd.arg("--quiet");
        }
        if self == Self::Stalwart {
            // the addresses it tells apps and browsers
            cmd.env("STALWART_PUBLIC_URL", cfg.stalwart.public_url(cfg));
            cmd.env("TMPDIR", crate::stalwart::temp_dir(h)?);
        }
        let mut child = cmd
            .arg("--config")
            .arg(&conf)
            .stdin(std::process::Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log)
            .process_group(0) // survive the dashboard and its Ctrl-C
            .spawn()
            .with_context(|| format!("starting {}", self.id()))?;
        let pid = child.id();
        std::fs::write(self.pid_path(h), pid.to_string())?;
        std::thread::spawn(move || {
            let _ = child.wait();
        }); // reap if we outlive it
        std::thread::sleep(std::time::Duration::from_millis(400));
        if self.status(h) == Status::Stopped {
            bail!(
                "{} exited immediately; see its log:\n{}",
                self.id(),
                self.tail_log(h, 6).join("\n")
            );
        }
        Ok(pid)
    }

    /// Apply a changed config: nothing to do for hot-reloading daemons, a restart for the rest.
    pub fn reload(self, h: &Home, cfg: &Config) -> Result<()> {
        self.write_config(h, cfg)?;
        if !self.hot_reloads() && matches!(self.status(h), Status::Running(_)) {
            self.stop(h)?;
            self.start(h, cfg)?;
        }
        Ok(())
    }

    pub fn stop(self, h: &Home) -> Result<()> {
        use nix::{
            sys::signal::{Signal, kill},
            unistd::Pid,
        };
        let Status::Running(pid) = self.status(h) else {
            return Ok(());
        };
        // without this note it is not brought back after a reboot (see `daemon`)
        let forget = || {
            let _ = std::fs::remove_file(self.pid_path(h));
        };
        let p = Pid::from_raw(pid as i32);
        kill(p, Signal::SIGTERM)?;
        // a database needs a moment to be closed
        for _ in 0..if self == Self::Stalwart { 200 } else { 30 } {
            std::thread::sleep(std::time::Duration::from_millis(100));
            if self.status(h) == Status::Stopped {
                forget();
                return Ok(());
            }
        }
        kill(p, Signal::SIGKILL)?;
        forget();
        Ok(())
    }

    pub fn tail_log(self, h: &Home, n: usize) -> Vec<String> {
        use std::io::{Read, Seek, SeekFrom};
        let Ok(mut f) = std::fs::File::open(self.log_path(h)) else {
            return vec![];
        };
        let len = f.metadata().map(|m| m.len()).unwrap_or(0);
        let start = len.saturating_sub(64 * 1024);
        let mut buf = String::new();
        if f.seek(SeekFrom::Start(start)).is_err() {
            return vec![];
        }
        let _ = f.read_to_string(&mut buf); // tolerates a cut first line
        let lines: Vec<String> = buf.lines().map(strip_ansi).collect();
        lines[lines.len().saturating_sub(n)..].to_vec()
    }

    /// Install from the newest release (`Source::Release`) or build from source (`Source::Git`).
    pub fn install(self, h: &Home, src: crate::install::Source) -> Result<String> {
        crate::install::install(self, src, h)
    }
}

pub fn strip_ansi(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\u{1b}' {
            if it.peek() == Some(&'[') {
                for d in it.by_ref() {
                    if d.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
        } else {
            o.push(c);
        }
    }
    o
}
