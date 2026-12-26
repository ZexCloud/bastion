//! Answers what plugins ask for, after looking at their permissions.

use super::{Installed, Perm, clean, folder, perm::Url, service};
use crate::{
    config::Config,
    paths::{Home, write_private},
};
use anyhow::{Context, Result, bail};
use bastion_plugin::proto::{Call, Field, Info, Output, Response};
use serde_json::{Map, Value, json};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, Mutex, mpsc::Sender},
    time::{Duration, Instant},
};

const MOST: u64 = 8 << 20;

/// Something for the dashboard to do.
#[derive(Clone, Debug)]
pub enum Wish {
    Notify(bool, String),
    Ask {
        id: String,
        title: String,
        fields: Vec<Field>,
    },
    Confirm {
        id: String,
        text: String,
    },
    /// name of the tab, command for `sh -c`
    Terminal(String, String),
}

pub type Theme = Arc<Mutex<Vec<(String, String)>>>;

/// A plugin as seen from here.
pub struct Desk {
    pub home: Home,
    pub id: String,
    pub perms: Vec<Perm>,
    pub settings: BTreeMap<String, String>,
    pub theme: Theme,
    /// the dashboard; `None` in the background process
    pub screen: Option<Sender<Wish>>,
}

impl Desk {
    pub fn new(
        h: &Home,
        p: &Installed,
        m: &super::Manifest,
        theme: Theme,
        screen: Option<Sender<Wish>>,
    ) -> Result<Self> {
        // from what was agreed to, not from what the file says
        let perms = p
            .permissions
            .iter()
            .map(|s| s.parse())
            .collect::<Result<_>>()?;
        let settings = m
            .settings
            .iter()
            .map(|s| {
                let v = p.settings.get(&s.key).unwrap_or(&s.default);
                (s.key.clone(), v.clone())
            })
            .collect();
        std::fs::create_dir_all(folder(h, &p.name).join("data"))?;
        Ok(Self {
            home: h.clone(),
            id: p.name.clone(),
            perms,
            settings,
            theme,
            screen,
        })
    }

    pub fn log(&self, text: &str) {
        super::log(&self.home, &self.id, text);
    }

    fn dir(&self) -> PathBuf {
        folder(&self.home, &self.id)
    }
    pub fn data(&self) -> PathBuf {
        self.dir().join("data")
    }

    /// JSON in, JSON out.
    pub fn answer(&self, text: &str) -> String {
        let r = serde_json::from_str::<Call>(text)
            .context("Bastion does not understand this call")
            .and_then(|c| self.call(c));
        match r {
            Ok(v) => json!({ "ok": v }),
            Err(e) => {
                let e = format!("{e:#}");
                self.log(&format!("refused or failed: {e}"));
                json!({ "error": e })
            }
        }
        .to_string()
    }

    fn call(&self, c: Call) -> Result<Value> {
        Ok(match c {
            Call::Info => serde_json::to_value(self.info())?,
            Call::Log { text } => {
                self.log(&text);
                Value::Null
            }
            Call::Setting { key } => match self.settings.get(&key) {
                Some(v) => json!(v),
                None => bail!("there is no setting '{key}' in the manifest"),
            },
            Call::Load { key } => self.store()?.remove(&key).unwrap_or_default(),
            Call::Save { key, value } => {
                self.keep(&key, value)?;
                Value::Null
            }
            Call::Notify { text, good } => {
                let text = clean(&text, 300);
                if self.screen.is_some() {
                    self.wish(Wish::Notify(good, text))?;
                } else {
                    self.log(&text);
                }
                Value::Null
            }
            Call::Problem { text } => {
                let f = self.dir().join("problem");
                if text.trim().is_empty() {
                    let _ = std::fs::remove_file(f);
                } else {
                    write_private(&f, &text)?;
                }
                Value::Null
            }
            Call::Ask { id, title, fields } => {
                if fields.is_empty() || fields.len() > 12 {
                    bail!("a form has 1 to 12 fields");
                }
                self.wish(Wish::Ask { id, title, fields })?;
                Value::Null
            }
            Call::Confirm { id, text } => {
                self.wish(Wish::Confirm { id, text })?;
                Value::Null
            }
            Call::Http {
                url,
                method,
                headers,
                body,
            } => serde_json::to_value(self.http(&url, &method, &headers, body.as_deref())?)?,
            Call::Download {
                url,
                to,
                sha256,
                executable,
            } => {
                self.download(&url, &to, &sha256, executable)?;
                Value::Null
            }
            Call::Read { path } => {
                let p = self.place(&path, false)?;
                if !p.is_file() {
                    bail!("{path} is not a file");
                }
                let mut b = vec![];
                std::fs::File::open(&p)
                    .and_then(|f| f.take(MOST + 1).read_to_end(&mut b))
                    .with_context(|| format!("reading {path}"))?;
                if b.len() as u64 > MOST {
                    bail!("{path} is larger than 8 MiB");
                }
                json!(String::from_utf8_lossy(&b))
            }
            Call::Write { path, text } => {
                let p = self.place(&path, true)?;
                if let Some(d) = p.parent() {
                    std::fs::create_dir_all(d)?;
                }
                std::fs::write(&p, text).with_context(|| format!("writing {path}"))?;
                Value::Null
            }
            Call::Remove { path } => {
                let p = self.place(&path, true)?;
                std::fs::remove_file(&p).with_context(|| format!("deleting {path}"))?;
                Value::Null
            }
            Call::List { path } => {
                let p = self.place(&path, false)?;
                let mut v: Vec<String> = std::fs::read_dir(&p)
                    .with_context(|| format!("reading {path}"))?
                    .flatten()
                    .take(10_000)
                    .map(|e| {
                        let n = e.file_name().to_string_lossy().into_owned();
                        if e.path().is_dir() { n + "/" } else { n }
                    })
                    .collect();
                v.sort();
                json!(v)
            }
            Call::Run {
                program,
                args,
                stdin,
                timeout,
            } => {
                let bin = self.may_run(&program, &args)?;
                let secs = if timeout == 0 { 60 } else { timeout.min(600) };
                serde_json::to_value(
                    execute(
                        Command::new(&bin).args(&args).current_dir(self.data()),
                        &stdin,
                        Duration::from_secs(secs.into()),
                    )
                    .with_context(|| program)?,
                )?
            }
            Call::Terminal { program, args } => {
                let bin = self.may_run(&program, &args)?;
                let words: Vec<String> = std::iter::once(&bin)
                    .chain(&args)
                    .map(|a| quote(a))
                    .collect();
                self.wish(Wish::Terminal(
                    clean(&format!("{}: {program}", self.id), 40),
                    words.join(" "),
                ))?;
                Value::Null
            }
            Call::Service {
                name,
                program,
                args,
                env,
                input,
            } => {
                self.need(Perm::Service)?;
                let program = self.may_run(&program, &args)?;
                service::set(
                    &self.home,
                    &self.id,
                    &name,
                    service::Spec {
                        program,
                        args,
                        env,
                        input,
                    },
                )?;
                Value::Null
            }
            Call::Input { name, text } => {
                self.need(Perm::Service)?;
                service::input(&self.home, &self.id, &name, &text)?;
                Value::Null
            }
            Call::Printed { name, lines } => {
                self.need(Perm::Service)?;
                let n = if lines == 0 { 100 } else { lines.min(2000) };
                json!(service::printed(&self.home, &self.id, &name, n.into())?)
            }
            Call::Unservice { name } => {
                self.need(Perm::Service)?;
                service::unset(&self.home, &self.id, &name)?;
                Value::Null
            }
            Call::Running { name } => {
                self.need(Perm::Service)?;
                json!(service::running(&self.home, &self.id, &name))
            }
            Call::Publish { name, host, port } => {
                self.need(Perm::Publish)?;
                json!(self.publish(&name, &host, port)?)
            }
            Call::Unpublish { name } => {
                self.need(Perm::Publish)?;
                self.unpublish(&name)?;
                Value::Null
            }
            Call::Open { name, port, udp } => {
                self.need(Perm::Open)?;
                json!(self.open(&name, port, udp)?)
            }
            Call::Close { name } => {
                self.need(Perm::Open)?;
                self.close(&name)?;
                Value::Null
            }
        })
    }

    fn need(&self, p: Perm) -> Result<()> {
        if !self.perms.contains(&p) {
            bail!(
                "not allowed: \"{}\" is missing in its permissions",
                match p {
                    Perm::Service => "service",
                    Perm::Open => "open",
                    _ => "publish",
                }
            );
        }
        Ok(())
    }

    fn wish(&self, w: Wish) -> Result<()> {
        match &self.screen {
            Some(s) => s.send(w).context("the dashboard was closed"),
            None => bail!("nobody is looking: this runs in the background"),
        }
    }

    fn info(&self) -> Info {
        Info {
            bastion: env!("CARGO_PKG_VERSION").into(),
            api: super::API,
            hostname: std::fs::read_to_string("/proc/sys/kernel/hostname")
                .unwrap_or_default()
                .trim()
                .into(),
            arch: std::env::consts::ARCH.into(),
            root: crate::selfupdate::uid() == 0,
            domain: Config::load(&self.home)
                .ok()
                .and_then(|c| domain(&c))
                .unwrap_or_default(),
            now: crate::ddns::now(),
            data: self.data().display().to_string(),
            theme: self.theme.lock().map(|t| t.clone()).unwrap_or_default(),
        }
    }

    // ---------------------------------------------------------------- kept values

    fn store_file(&self) -> PathBuf {
        self.dir().join("store.json")
    }

    fn store(&self) -> Result<Map<String, Value>> {
        match std::fs::read_to_string(self.store_file()) {
            Ok(s) => serde_json::from_str(&s).context("what the plugin kept is damaged"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Map::new()),
            Err(e) => Err(e.into()),
        }
    }

    fn keep(&self, key: &str, value: Value) -> Result<()> {
        // the dashboard and the background process may both be at it
        let lock = std::fs::File::create(self.dir().join("store.lock"))?;
        lock.lock()?;
        let mut m = self.store()?;
        if value.is_null() {
            m.remove(key);
        } else {
            m.insert(key.into(), value);
        }
        let s = serde_json::to_string(&m)?;
        if s.len() as u64 > MOST {
            bail!("a plugin can keep at most 8 MiB this way; use a file");
        }
        write_private(&self.store_file(), &s)
    }

    // ---------------------------------------------------------------- files

    /// Where `path` really is, if the plugin may go there.
    fn place(&self, path: &str, write: bool) -> Result<PathBuf> {
        let p = Path::new(path);
        if path.contains('\0') || p.components().any(|c| c == Component::ParentDir) {
            bail!("paths with .. are not allowed");
        }
        let own = std::fs::canonicalize(self.data())?;
        if !p.is_absolute() {
            let real = resolve(&own.join(p))?;
            if !real.starts_with(&own) {
                bail!("{path} leads out of the plugin's folder");
            }
            return Ok(real);
        }
        let real = resolve(p)?;
        if real.starts_with(&own) {
            return Ok(real);
        }
        // passwords and keys are in there
        if std::fs::canonicalize(&self.home.root).is_ok_and(|r| real.starts_with(r)) {
            bail!("Bastion's own folder is off limits");
        }
        let fine = self.perms.iter().any(|a| match a {
            Perm::Write(d) => resolve(d).is_ok_and(|d| real.starts_with(d)),
            Perm::Read(d) => !write && resolve(d).is_ok_and(|d| real.starts_with(d)),
            _ => false,
        });
        if !fine {
            bail!(
                "not allowed: \"{}:{path}\" is missing in its permissions",
                if write { "write" } else { "read" }
            );
        }
        Ok(real)
    }

    /// The program to start, if the plugin may.
    fn may_run(&self, program: &str, args: &[String]) -> Result<String> {
        if program.is_empty()
            || args
                .iter()
                .chain([&program.to_string()])
                .any(|a| a.contains('\0'))
        {
            bail!("no program given");
        }
        if !self.perms.iter().any(|p| p.allows_run(program, args)) {
            bail!("not allowed: \"run:{program}\" is missing in its permissions");
        }
        Ok(match program.strip_prefix("./") {
            // one it downloaded
            Some(own) => self.place(own, false)?.display().to_string(),
            None => program.into(),
        })
    }

    // ---------------------------------------------------------------- network

    fn may_reach(&self, url: &str) -> Result<()> {
        let u: Url = url.parse()?;
        if !self.perms.iter().any(|p| p.allows_net(&u)) {
            bail!(
                "not allowed: \"net:{}{}\" is missing in its permissions",
                u.host,
                match (u.tls, u.port) {
                    (true, 443) | (false, 80) => String::new(),
                    (_, p) => format!(":{p}"),
                }
            );
        }
        Ok(())
    }

    fn http(
        &self,
        url: &str,
        method: &str,
        headers: &[(String, String)],
        body: Option<&str>,
    ) -> Result<Response> {
        self.may_reach(url)?;
        let token = |s: &str| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        };
        if !token(method) {
            bail!("bad method");
        }
        use crate::http::quote;
        // curl reads files for values that begin with @, so names are checked and bodies are "raw"
        let mut c = format!(
            "silent\nshow-error\ngloboff\nmax-time = 30\nmax-filesize = {MOST}\nproto = \"=http,https\"\ninclude\nurl = {}\nwrite-out = \"\\n%{{http_code}}\"\n",
            quote(url)
        );
        if method.eq_ignore_ascii_case("HEAD") {
            c.push_str("head\n");
        } else {
            c.push_str(&format!("request = {}\n", quote(method)));
        }
        for (k, v) in headers {
            if !token(k) || v.chars().any(char::is_control) {
                bail!("bad header '{}'", clean(k, 40));
            }
            c.push_str(&format!("header = {}\n", quote(&format!("{k}: {v}"))));
        }
        if let Some(b) = body {
            c.push_str(&format!("data-raw = {}\n", quote(b)));
        }
        let o = execute(
            Command::new("curl").args(["-q", "--config", "-"]),
            &c,
            Duration::from_secs(40),
        )
        .context("curl")?;
        if o.code != 0 {
            bail!("{}", o.stderr.trim());
        }
        let (mut rest, code) = o.stdout.rsplit_once('\n').unwrap_or(("", &o.stdout));
        let status: u16 = code.trim().parse().unwrap_or(0);
        let mut headers = vec![];
        // "100 Continue" and a proxy's answer come before the real one
        while rest.starts_with("HTTP/") {
            let (head, tail) = rest.split_once("\r\n\r\n").unwrap_or((rest, ""));
            headers = head
                .lines()
                .skip(1)
                .filter_map(|l| l.split_once(':'))
                .map(|(k, v)| (k.trim().to_lowercase(), v.trim().to_string()))
                .collect();
            rest = tail;
            let n = head.split_whitespace().nth(1);
            if n == Some(code.trim()) {
                break;
            }
        }
        Ok(Response {
            status,
            headers,
            body: rest.to_string(),
        })
    }

    fn download(&self, url: &str, to: &str, sha256: &str, executable: bool) -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        self.may_reach(url)?;
        if Path::new(to).is_absolute() {
            bail!("downloads go to the plugin's own folder: give just a name");
        }
        let to = self.place(to, true)?;
        std::fs::create_dir_all(to.parent().context("no name given")?)?;
        let tmp = to.with_extension("part");
        let r = (|| {
            let o = execute(
                Command::new("curl")
                    .args(["-q", "-fsSL", "--globoff", "--proto", "=http,https"])
                    .args(["--proto-redir", "=https", "--retry", "2", "-o"])
                    .arg(&tmp)
                    .arg("--url")
                    .arg(url),
                "",
                Duration::from_secs(1800),
            )
            .context("curl")?;
            if o.code != 0 {
                bail!("{}", o.stderr.trim());
            }
            let got = crate::install::sha256_hex(&tmp)?;
            if !sha256.is_empty() && !sha256.eq_ignore_ascii_case(&got) {
                bail!("checksum mismatch: expected {sha256}, got {got}");
            }
            let mode = if executable { 0o755 } else { 0o644 };
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
            std::fs::rename(&tmp, &to)?;
            Ok(())
        })();
        if r.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        r
    }

    // ---------------------------------------------------------------- addresses

    fn row(&self, name: &str) -> Result<String> {
        if !super::valid_id(name) {
            bail!("the name must be lowercase letters, digits and -");
        }
        Ok(format!("{}{name}", Installed::row_prefix(&self.id)))
    }

    /// A row on the Ports tab like the user's own, which the rest of Bastion takes care of.
    fn publish(&self, name: &str, host: &str, port: u16) -> Result<String> {
        use crate::ports::{Expose, Kind};
        let row = self.row(name)?;
        let mut cfg = Config::load(&self.home)?;
        let mut host = host.trim().trim_end_matches('.').to_lowercase();
        if !host.contains('.') {
            let d =
                domain(&cfg).context("you have no domain yet: set one up first (? shows how)")?;
            host = format!("{host}.{d}");
        }
        let label = |l: &str| {
            !l.is_empty()
                && l.len() < 64
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        };
        if !host.split('.').all(label) || port == 0 {
            bail!("'{}' is not an address", clean(&host, 80));
        }
        if let Some(e) = cfg
            .ports
            .iter()
            .find(|e| e.name != row && e.kind.by_name() && e.hostname.eq_ignore_ascii_case(&host))
        {
            bail!("{host} is already used by '{}' on the Ports tab", e.name);
        }
        let url = match cfg.proxy.listen_port_tls {
            443 => format!("https://{host}"),
            p => format!("https://{host}:{p}"),
        };
        let target = format!("127.0.0.1:{port}");
        match cfg.ports.iter_mut().find(|e| e.name == row) {
            Some(e) if e.hostname == host && e.target == target && e.enabled => return Ok(url),
            Some(e) => {
                e.hostname = host;
                e.target = target;
                e.enabled = true;
            }
            None => cfg.ports.push(Expose {
                name: row,
                kind: Kind::Web,
                public_port: 0,
                target,
                hostname: host,
                enabled: true,
                auto: true,
                until: 0,
                site: Default::default(),
                group: String::new(),
            }),
        }
        cfg.save(&self.home)?;
        crate::auto::provision(&self.home, &cfg).apply(&mut cfg);
        cfg.save(&self.home)?;
        let (ok, lines) = crate::ports::sync(&self.home, &cfg);
        crate::router::after_change(&self.home, &cfg);
        if crate::daemon::has_work(&cfg) {
            crate::daemon::start(&self.home)?;
        }
        if !ok {
            bail!("{}", lines.join(" · "));
        }
        Ok(url)
    }

    fn unpublish(&self, name: &str) -> Result<()> {
        let row = self.row(name)?;
        let mut cfg = Config::load(&self.home)?;
        let had = cfg.ports.len();
        cfg.ports.retain(|e| e.name != row);
        if cfg.ports.len() != had {
            cfg.save(&self.home)?;
            crate::ports::sync(&self.home, &cfg);
            crate::router::after_change(&self.home, &cfg);
        }
        Ok(())
    }

    /// The program listens on the port itself; only the router has to let visitors through.
    fn open(&self, name: &str, port: u16, udp: bool) -> Result<String> {
        self.row(name)?;
        let mut cfg = Config::load(&self.home)?;
        let new = super::Opened {
            plugin: self.id.clone(),
            name: name.into(),
            port,
            udp,
        };
        let at = domain(&cfg).unwrap_or_default();
        if cfg.plugins.open.contains(&new) {
            return Ok(at);
        }
        if port == 0 {
            bail!("which port?");
        }
        cfg.plugins
            .open
            .retain(|o| !(o.plugin == new.plugin && o.name == new.name));
        let taken = crate::router::wanted(&self.home, &cfg);
        if let Some(w) = taken
            .iter()
            .find(|w| (w.port, w.udp) == (port, udp) && w.name != self.id)
        {
            bail!("port {port} is already used by '{}'", w.name);
        }
        cfg.plugins.open.push(new);
        cfg.save(&self.home)?;
        crate::router::after_change(&self.home, &cfg);
        if crate::daemon::has_work(&cfg) {
            crate::daemon::start(&self.home)?;
        }
        Ok(at)
    }

    fn close(&self, name: &str) -> Result<()> {
        let mut cfg = Config::load(&self.home)?;
        let had = cfg.plugins.open.len();
        cfg.plugins
            .open
            .retain(|o| !(o.plugin == self.id && o.name == name));
        if cfg.plugins.open.len() != had {
            cfg.save(&self.home)?;
            crate::router::after_change(&self.home, &cfg);
        }
        Ok(())
    }
}

/// The user's own domain: the first name kept pointed at this machine.
pub fn domain(cfg: &Config) -> Option<String> {
    cfg.ddns
        .entries
        .iter()
        .find(|e| e.enabled)
        .map(|e| e.host.trim_start_matches("*.").to_string())
}

/// Follow links in the part of a path that exists.
fn resolve(p: &Path) -> Result<PathBuf> {
    let mut rest = vec![];
    let mut at = p;
    loop {
        if let Ok(real) = std::fs::canonicalize(at) {
            return Ok(rest.iter().rev().fold(real, |p, n| p.join(n)));
        }
        // a link to nowhere: writing would create what it points to
        if std::fs::symlink_metadata(at).is_ok() {
            bail!("{} is a broken link or not readable", at.display());
        }
        match (at.parent(), at.file_name()) {
            (Some(up), Some(n)) => {
                rest.push(n);
                at = up;
            }
            _ => bail!("{} does not exist", p.display()),
        }
    }
}

/// One word for a shell.
fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Run a program to its end, with limits on time and output.
pub(super) fn execute(c: &mut Command, stdin: &str, limit: Duration) -> Result<Output> {
    use std::os::unix::process::CommandExt;
    let mut child = c
        // so that its messages can be understood by programs
        .env("LC_ALL", "C.UTF-8")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .context("could not start (is it installed?)")?;
    if let Some(mut i) = child.stdin.take() {
        let s = stdin.to_string();
        std::thread::spawn(move || i.write_all(s.as_bytes()));
    }
    fn gather(r: Option<impl Read + Send + 'static>) -> std::sync::mpsc::Receiver<Vec<u8>> {
        let (tx, rx) = std::sync::mpsc::channel();
        if let Some(mut r) = r {
            std::thread::spawn(move || {
                let mut b = vec![];
                let _ = r.by_ref().take(MOST + 4096).read_to_end(&mut b);
                let _ = tx.send(b);
                // keep reading, or it would stop at a full pipe
                let _ = std::io::copy(&mut r, &mut std::io::sink());
            });
        }
        rx
    }
    let (out, err) = (gather(child.stdout.take()), gather(child.stderr.take()));
    let end = Instant::now() + limit;
    let group = nix::unistd::Pid::from_raw(child.id() as i32);
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break s;
        }
        if Instant::now() > end {
            let _ = nix::sys::signal::killpg(group, nix::sys::signal::Signal::SIGKILL);
            let _ = child.wait();
            bail!("it did not finish within {} seconds", limit.as_secs());
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    // something it left running may still hold on to the output
    let text = |r: std::sync::mpsc::Receiver<Vec<u8>>| {
        let b = r.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
        String::from_utf8_lossy(&b).into_owned()
    };
    Ok(Output {
        code: status.code().unwrap_or(-1),
        stdout: text(out),
        stderr: text(err),
    })
}
