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
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Running(u32),
    Stopped,
}

impl Service {
    pub const ALL: [Service; 3] = [Service::Rpxy, Service::RpxyL4, Service::Hickory];

    pub fn id(self) -> &'static str {
        match self {
            Self::Rpxy => "rpxy",
            Self::RpxyL4 => "rpxy-l4",
            Self::Hickory => "hickory-dns",
        }
    }
    pub fn title(self) -> &'static str {
        match self {
            Self::Rpxy => "HTTP(S) proxy",
            Self::RpxyL4 => "L4 proxy",
            Self::Hickory => "DNS server",
        }
    }
    /// rpxy and rpxy-l4 watch their config file; hickory must be restarted.
    pub fn hot_reloads(self) -> bool {
        self != Self::Hickory
    }
    fn release_base(self) -> &'static str {
        match self {
            Self::Rpxy => "https://github.com/junkurihara/rust-rpxy/releases/latest/download",
            Self::RpxyL4 => "https://github.com/junkurihara/rust-rpxy-l4/releases/latest/download",
            Self::Hickory => "",
        }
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
        std::env::var_os("PATH").and_then(|p| {
            std::env::split_paths(&p)
                .map(|d| d.join(self.id()))
                .find(|c| c.is_file())
        })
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
            Self::Rpxy => (cfg.proxy.validate(), cfg.proxy.render(h)),
            Self::RpxyL4 => (cfg.l4.validate(), cfg.l4.render()),
            Self::Hickory => (
                cfg.nameserver.validate(),
                cfg.nameserver.render(&h.zone_dir()),
            ),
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
        let conf = self.write_config(h, cfg)?;
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.log_path(h))?;
        use std::os::unix::process::CommandExt;
        let mut child = std::process::Command::new(bin)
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
        let p = Pid::from_raw(pid as i32);
        kill(p, Signal::SIGTERM)?;
        for _ in 0..30 {
            std::thread::sleep(std::time::Duration::from_millis(100));
            if self.status(h) == Status::Stopped {
                return Ok(());
            }
        }
        kill(p, Signal::SIGKILL)?;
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

    /// Download the latest static (musl) release from GitHub into `bin/`.
    pub fn install(self, h: &Home) -> Result<String> {
        h.ensure()?;
        if self == Self::Hickory {
            // no prebuilt binaries are published: build the pure-Rust crate from crates.io
            let st = std::process::Command::new("cargo")
                .args(["install", "hickory-dns", "--locked", "--root"])
                .arg(&h.root)
                .status()
                .context("cargo is required to build hickory-dns")?;
            if !st.success() {
                bail!("cargo install hickory-dns failed");
            }
            let _ = std::fs::rename(
                h.root.join("bin/hickory-dns"),
                h.bin_dir().join("hickory-dns"),
            );
            return Ok(format!(
                "installed {}",
                h.bin_dir().join("hickory-dns").display()
            ));
        }
        let arch = match std::env::consts::ARCH {
            "x86_64" => "x86_64",
            "aarch64" => "aarch64",
            a => bail!("no prebuilt {} for {a}", self.id()),
        };
        let url = format!(
            "{}/{}-{arch}-unknown-linux-musl.tar.gz",
            self.release_base(),
            self.id()
        );
        let dir = h.bin_dir();
        let tmp = dir.join(format!("{}.download", self.id()));
        let st = std::process::Command::new("curl")
            .args(["-fsSL", "--retry", "3", "-o"])
            .arg(&tmp)
            .arg(&url)
            .status()
            .context("curl is required to download releases")?;
        if !st.success() {
            bail!("download failed: {url}");
        }
        let st = std::process::Command::new("tar")
            .arg("xzf")
            .arg(&tmp)
            .arg("-C")
            .arg(&dir)
            .status()
            .context("tar is required")?;
        let _ = std::fs::remove_file(&tmp);
        if !st.success() {
            bail!("could not unpack {url}");
        }
        let bin = dir.join(self.id());
        if !bin.is_file() {
            bail!("archive did not contain {}", self.id());
        }
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755))?;
        Ok(format!("installed {}", bin.display()))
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
