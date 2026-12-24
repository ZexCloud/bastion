//! The "Mail & Cloud" goal: a Stalwart server for calendars, contacts and files (mail between its
//! own accounts for now; internet mail is the next step), set up without its web wizard.
//!
//! Stalwart keeps its settings in its own database and is managed over JMAP. For the first setup it
//! runs in recovery mode on a loopback port nobody else can reach; afterwards Bastion signs in with
//! an administrator account of its own. Visitors reach it through the HTTP proxy only.

use crate::{
    config::Config,
    http,
    paths::Home,
    service::{Service, Status},
};
use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

/// Bastion's own administrator inside Stalwart.
pub const ADMIN: &str = "bastion";
/// Name of the row on the Ports tab.
pub const ROW: &str = "cloud";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct StalwartConfig {
    /// where people reach it, e.g. `cloud.example.org`
    pub hostname: String,
    /// what comes after the @ in account names
    pub domain: String,
    /// loopback port behind the HTTP proxy
    pub port: u16,
    /// password of [`ADMIN`]; empty = not set up
    pub secret: String,
    /// mail with the outside world
    pub mail: bool,
    /// largest file in MiB; 0 = as much as this machine's memory allows
    pub max_file_mb: u64,
    pub mail_ports: crate::mailout::MailPorts,
}

impl Default for StalwartConfig {
    fn default() -> Self {
        Self {
            hostname: String::new(),
            domain: String::new(),
            port: 8920,
            secret: String::new(),
            mail: false,
            max_file_mb: 0,
            mail_ports: Default::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub id: String,
    /// also what to sign in with
    pub email: String,
    pub name: String,
    /// bytes
    pub used: u64,
    /// the most it may use, 0 = no limit
    pub quota: u64,
    pub admin: bool,
}

/// A twelfth of the memory, so that an upload takes a third at most; 25 MiB to 1 GiB.
pub fn file_limit(ram: u64) -> u64 {
    (ram / 12).clamp(25 << 20, 1 << 30)
}

fn random(n: usize) -> String {
    use rand_core::RngCore;
    let mut b = vec![0u8; n];
    rand_core::OsRng.fill_bytes(&mut b);
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// `anna` from "Anna", or an explanation.
pub fn account_name(typed: &str) -> Result<String> {
    let n = typed.trim().to_lowercase();
    let n = n.split('@').next().unwrap_or("").to_string();
    if n.is_empty()
        || n.starts_with(['.', '-'])
        || n.ends_with('.')
        || n.contains("..")
        || !n
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        bail!("the name is the part before the @: letters, digits, dot, - and _");
    }
    if n == ADMIN {
        bail!("'{ADMIN}' is the account Bastion itself uses; pick another name");
    }
    Ok(n)
}

/// One request with several method calls. The first thing the server refuses is the error.
fn call(port: u16, user: &str, pass: &str, calls: Value) -> Result<Vec<Value>> {
    let auth = format!("Basic {}", B64.encode(format!("{user}:{pass}")));
    let h = [
        ("Authorization", auth.as_str()),
        ("Content-Type", "application/json"),
    ];
    let body = json!({
        "using": ["urn:ietf:params:jmap:core", "urn:stalwart:jmap"],
        "methodCalls": calls,
    });
    let r = http::request(
        "POST",
        &format!("http://127.0.0.1:{port}/jmap/"),
        &h,
        Some(&body.to_string()),
        &["--noproxy", "*"],
    )
    .context("Stalwart does not answer")?;
    match r.status {
        200 => {}
        401 => bail!("Stalwart does not accept Bastion's password any more"),
        s => bail!("Stalwart answered HTTP {s}"),
    }
    let v: Value = serde_json::from_str(&r.body).context("Stalwart sent something unexpected")?;
    let mut out = vec![];
    for m in v["methodResponses"].as_array().into_iter().flatten() {
        if let Some(e) = refusal(m) {
            bail!("{e}");
        }
        out.push(m[1].clone());
    }
    if out.is_empty() {
        bail!("Stalwart sent an empty answer");
    }
    Ok(out)
}

/// What a method response complains about.
pub fn refusal(m: &Value) -> Option<String> {
    let words = |e: &Value| {
        let d = e["description"].as_str().or(e["type"].as_str());
        // several lines would break the message line
        let d = d.unwrap_or("refused").replace('\n', " ");
        // "Invalid value for property" says little without the name
        match e["properties"][0].as_str() {
            Some(p) if p != "secret" && !p.is_empty() => format!("{d} ({p})"),
            _ => d,
        }
    };
    if m[0] == "error" {
        return Some(words(&m[1]));
    }
    ["notCreated", "notUpdated", "notDestroyed"]
        .iter()
        .find_map(|k| m[1][k].as_object()?.values().next().map(words))
}

/// Stalwart wants nothing rather than an empty text.
fn text(s: &str) -> Option<&str> {
    Some(s.trim()).filter(|s| !s.is_empty())
}

fn created(v: &Value, key: &str) -> Result<String> {
    v["created"][key]["id"]
        .as_str()
        .map(String::from)
        .context("Stalwart did not say what it created")
}

/// Little memory: smaller caches than Stalwart's defaults, which assume a real server.
fn small() -> bool {
    // for tests on a big machine
    if std::env::var_os("BASTION_SMALL").is_some() {
        return true;
    }
    let m = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    crate::sysinfo::parse_meminfo(&m).0 < 2 << 30
}

impl StalwartConfig {
    pub fn ready(&self) -> bool {
        !self.secret.is_empty()
    }

    pub fn data_path(h: &Home) -> PathBuf {
        h.root.join("stalwart").join("data")
    }

    fn admin(&self) -> String {
        format!("{ADMIN}@{}", self.domain)
    }

    pub(crate) fn basic(&self) -> String {
        format!(
            "Basic {}",
            B64.encode(format!("{}:{}", self.admin(), self.secret))
        )
    }

    /// The largest file accepted, in bytes. Stalwart holds an upload in memory, four times over at
    /// its worst, so its default is too small for photos and videos on a real server, and an
    /// unlimited one would let a single video crash a small machine.
    pub fn max_file(&self) -> u64 {
        if self.max_file_mb > 0 {
            return self.max_file_mb << 20;
        }
        let m = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
        file_limit(crate::sysinfo::parse_meminfo(&m).0)
    }

    /// Space one account may use, in bytes; 0 = no limit.
    pub fn set_quota(&self, id: &str, bytes: u64) -> Result<()> {
        let q = if bytes == 0 {
            json!({})
        } else {
            json!({"maxDiskQuota": bytes})
        };
        self.update(id, json!({"quotas": q}))
    }

    pub(crate) fn api(&self, calls: Value) -> Result<Vec<Value>> {
        if !self.ready() {
            bail!("not set up yet");
        }
        call(self.port, &self.admin(), &self.secret, calls)
    }

    /// The only settings outside its database: where the database is.
    pub fn render(h: &Home) -> String {
        let mut v = json!({"@type": "RocksDb", "path": Self::data_path(h)});
        if small() {
            v["bufferSize"] = json!(32 << 20);
            v["cacheSize"] = json!(32 << 20);
        }
        v.to_string()
    }

    pub fn public_url(&self, cfg: &Config) -> String {
        match cfg.proxy.listen_port_tls {
            443 => format!("https://{}", self.hostname),
            p => format!("https://{}:{p}", self.hostname),
        }
    }

    pub fn validate(&self) -> Result<()> {
        for (what, v) in [("address", &self.hostname), ("domain", &self.domain)] {
            let fine = v.contains('.')
                && !v.starts_with('.')
                && !v.ends_with('.')
                && !v.contains("..")
                && v.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.');
            if !fine {
                bail!("the {what} must be a name like cloud.example.org");
            }
        }
        Ok(())
    }

    /// First setup: settings, Bastion's administrator and the first person. The server is stopped
    /// again afterwards. Returns the settings to save.
    pub fn setup(&self, h: &Home, person: &str, full_name: &str, password: &str) -> Result<Self> {
        self.validate()?;
        let person = account_name(person)?;
        let bin = Service::Stalwart
            .binary(h)
            .context("Stalwart is not installed")?;
        if matches!(Service::Stalwart.status(h), Status::Running(_)) {
            bail!("Stalwart is running already");
        }
        let data = Self::data_path(h);
        if std::fs::read_dir(&data).is_ok_and(|mut d| d.next().is_some()) {
            bail!(
                "there is data of an earlier setup in {}: move it away to start anew",
                data.display()
            );
        }
        let new = Self {
            secret: random(24),
            ..self.clone()
        };
        let made = (|| -> Result<()> {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&data)?;
            let t = Temp::start(h, &bin)?;
            new.configure(&t, &person, full_name.trim(), password)?;
            t.stop()
        })();
        if let Err(e) = made {
            // nothing of value is in there yet, and the next try needs it empty
            let _ = std::fs::remove_dir_all(&data);
            return Err(e);
        }
        Ok(new)
    }

    fn configure(&self, t: &Temp, person: &str, full_name: &str, password: &str) -> Result<()> {
        let d = t.call(json!([[
            "x:Domain/set",
            {"create": {"d": {
                "name": self.domain,
                "certificateManagement": {"@type": "Manual"},
                "dkimManagement": {"@type": "Automatic"},
                "dnsManagement": {"@type": "Manual"},
                "subAddressing": {"@type": "Enabled"},
            }}},
            "0"
        ]]))?;
        let domain = created(&d[0], "d")?;
        let mut system = json!({"defaultHostname": self.hostname, "defaultDomainId": domain});
        let mut calls = vec![];
        if small() {
            system["maxBufferedMemory"] = json!(64 << 20);
            calls.push(json!(["x:Cache/set", {"update": {"singleton": {
                "messagesLarge": 0, "groupwareLarge": 0, "messages": 64 << 20, "exchange": 4 << 20,
            }}}, "cache"]));
        }
        let user = |name: &str, desc: &str, secret: &str, role: &str| {
            json!({
                "@type": "User", "name": name, "domainId": domain, "description": text(desc),
                "roles": {"@type": role},
                "credentials": {"0": {"@type": "Password", "secret": secret}},
            })
        };
        calls.extend([
            json!(["x:SystemSettings/set", {"update": {"singleton": system}}, "system"]),
            // one listener only, for the proxy: with none, Stalwart opens its seven default ports
            json!(["x:NetworkListener/set", {"create": {"http": {
                "name": "http", "bind": {format!("127.0.0.1:{}", self.port): true},
                "protocol": "http", "useTls": false,
            }}}, "listener"]),
            json!(["x:Http/set", {"update": {"singleton": {"clientIpSource": "xForwardedFor"}}}, "http"]),
            // behind the L4 proxy every visitor looks like this machine (see `sync_visitors`): one
            // person's typing errors must not lock out everybody
            json!(["x:AllowedIp/set", {"create": {"me": {
                "address": "127.0.0.1", "reason": "the proxy and Bastion on this machine",
            }}}, "allow"]),
            json!(["x:Tracer/set", {"create": {"out": {
                "@type": "Stdout", "level": "info", "ansi": false, "buffered": false,
            }}}, "log"]),
            json!(["x:Account/set", {"create": {
                "admin": user(ADMIN, "Bastion (do not delete)", &self.secret, "Admin"),
            }}, "admin"]),
            json!(["x:Account/set", {"create": {
                "first": user(person, full_name, password, "Admin"),
            }}, "first"]),
        ]);
        t.call(Value::Array(calls)).map(|_| ())
    }

    // ------------------------------------------------------ accounts

    pub fn accounts(&self) -> Result<Vec<Account>> {
        let r = self.api(json!([["x:Account/get", {"ids": null}, "0"]]))?;
        let mut v: Vec<Account> = r[0]["list"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|a| a["@type"] == "User" && a["name"] != ADMIN)
            .filter_map(|a| {
                Some(Account {
                    id: a["id"].as_str()?.into(),
                    email: a["emailAddress"].as_str()?.into(),
                    name: a["description"].as_str().unwrap_or("").into(),
                    used: a["usedDiskQuota"].as_u64().unwrap_or(0),
                    quota: a["quotas"]["maxDiskQuota"].as_u64().unwrap_or(0),
                    admin: a["roles"]["@type"] == "Admin",
                })
            })
            .collect();
        v.sort_by(|a, b| a.email.cmp(&b.email));
        Ok(v)
    }

    pub fn add_account(&self, name: &str, full_name: &str, password: &str) -> Result<String> {
        let name = account_name(name)?;
        let r = self.api(json!([["x:Domain/get", {"ids": null, "properties": ["name"]}, "0"]]))?;
        let domain = r[0]["list"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|d| d["name"] == self.domain.as_str())
            .and_then(|d| d["id"].as_str())
            .with_context(|| format!("Stalwart has no domain {}", self.domain))?;
        self.api(json!([["x:Account/set", {"create": {"a": {
            "@type": "User", "name": name, "domainId": domain, "description": text(full_name),
            "credentials": {"0": {"@type": "Password", "secret": password}},
        }}}, "0"]]))?;
        Ok(format!("{name}@{}", self.domain))
    }

    fn update(&self, id: &str, patch: Value) -> Result<()> {
        self.api(json!([["x:Account/set", {"update": {id: patch}}, "0"]]))
            .map(|_| ())
    }

    /// Change the password and keep app passwords and passkeys.
    pub fn set_password(&self, id: &str, password: &str) -> Result<()> {
        let r = self.api(json!([[
            "x:Account/get", {"ids": [id], "properties": ["credentials"]}, "0"
        ]]))?;
        let c = &r[0]["list"][0]["credentials"];
        let slot = c
            .as_object()
            .into_iter()
            .flatten()
            .find(|(_, v)| v["@type"] == "Password")
            .map(|(k, _)| k.clone())
            .context("this account has no password to change")?;
        let mut patch = serde_json::Map::new();
        patch.insert(format!("credentials/{slot}/secret"), json!(password));
        self.update(id, Value::Object(patch))
    }

    pub fn set_admin(&self, id: &str, on: bool) -> Result<()> {
        let role = if on { "Admin" } else { "User" };
        self.update(id, json!({"roles": {"@type": role}}))
    }

    pub fn delete_account(&self, id: &str) -> Result<()> {
        self.api(json!([["x:Account/set", {"destroy": [id]}, "0"]]))
            .map(|_| ())
    }

    /// Lift all blocks. Stalwart blocks an address after many wrong passwords, and a phone that
    /// still has an old one can get everybody at home blocked. Returns the addresses.
    pub fn unblock(&self) -> Result<Vec<String>> {
        let r = self.api(json!([["x:BlockedIp/get", {"ids": null}, "0"]]))?;
        let (mut ids, mut who) = (vec![], vec![]);
        for b in r[0]["list"].as_array().into_iter().flatten() {
            ids.extend(b["id"].as_str().map(String::from));
            who.extend(b["address"].as_str().map(String::from));
        }
        if !ids.is_empty() {
            self.api(json!([
                ["x:BlockedIp/set", {"destroy": ids}, "0"],
                ["x:Action/set", {"create": {"r": {"@type": "ReloadBlockedIps"}}}, "1"],
            ]))?;
        }
        Ok(who)
    }

    /// Wait until it answers after a start.
    pub fn wait(&self) -> Result<()> {
        let end = Instant::now() + Duration::from_secs(60);
        while !crate::check::answers(&format!("127.0.0.1:{}", self.port)) {
            if Instant::now() > end {
                bail!("Stalwart does not answer; see its log below");
            }
            std::thread::sleep(Duration::from_millis(300));
        }
        Ok(())
    }
}

/// Set the size limit for files. Does nothing when that is settled already.
pub fn sync_files(h: &Home, cfg: &Config) -> Result<()> {
    let c = &cfg.stalwart;
    if !c.ready() || !matches!(Service::Stalwart.status(h), Status::Running(_)) {
        return Ok(());
    }
    let note = h.root.join("stalwart").join("max-file");
    let want = c.max_file().to_string();
    if std::fs::read_to_string(&note).is_ok_and(|s| s == want) {
        return Ok(());
    }
    c.wait()?;
    c.api(json!([
        ["x:FileStorage/set", {"update": {"singleton": {"maxSize": c.max_file()}}}, "0"],
        ["x:Action/set", {"create": {"r": {"@type": "ReloadSettings"}}}, "1"],
    ]))?;
    std::fs::write(note, want)?;
    Ok(())
}

/// Tell Stalwart where to find a visitor's address, for its rate limits and bans. The HTTP proxy
/// passes it on in a header. With the L4 proxy in front it does not know it either: everybody looks
/// like this machine, which Stalwart refuses in that header (HTTP 400 for all), so then the header
/// has to be ignored, and the limit for strangers holds for all of them together.
/// Does nothing when that is settled already.
pub fn sync_visitors(h: &Home, cfg: &Config) -> Result<()> {
    let c = &cfg.stalwart;
    if !c.ready() || !matches!(Service::Stalwart.status(h), Status::Running(_)) {
        return Ok(());
    }
    let (source, limit) = if cfg.l4.front {
        ("peer", 2000)
    } else {
        ("xForwardedFor", 100)
    };
    let note = h.root.join("stalwart").join("visitors");
    if std::fs::read_to_string(&note).is_ok_and(|s| s == source) {
        return Ok(());
    }
    c.wait()?;
    c.api(json!([
        ["x:Http/set", {"update": {"singleton": {
            "clientIpSource": source,
            "rateLimitAnonymous": {"count": limit, "period": 60000},
        }}}, "0"],
        ["x:Action/set", {"create": {"r": {"@type": "ReloadSettings"}}}, "1"],
    ]))?;
    std::fs::write(note, source)?;
    Ok(())
}

/// Put the row for the public address on the Ports tab: name, certificate and proxy follow from it.
pub fn sync_row(cfg: &mut Config) {
    let target = format!("127.0.0.1:{}", cfg.stalwart.port);
    let host = cfg.stalwart.hostname.clone();
    match cfg
        .ports
        .iter_mut()
        .find(|e| e.target == target && e.name != crate::mailout::SETUP_ROW)
    {
        Some(e) => e.hostname = host,
        None => {
            let mut name = ROW.to_string();
            let mut n = 2;
            while cfg.ports.iter().any(|e| e.name == name) {
                name = format!("{ROW}-{n}");
                n += 1;
            }
            cfg.ports.push(crate::ports::Expose {
                name,
                kind: crate::ports::Kind::Web,
                public_port: 0,
                target,
                hostname: host,
                enabled: true,
                auto: true,
                until: 0,
                site: Default::default(),
                group: String::new(),
            });
        }
    }
}

/// How to reach it from phones and computers.
pub fn how_to_connect(c: &StalwartConfig, url: &str, email: &str) -> Vec<String> {
    let mut v = vec![];
    if c.mail {
        v = vec![
            "Mail in Thunderbird: New account, type your name, the address and the password."
                .to_string(),
            "  It finds the rest. If not, choose manual setup:".into(),
            format!(
                "  Incoming  IMAP  {}  port {}  SSL/TLS",
                c.hostname, c.mail_ports.imaps
            ),
            format!(
                "  Outgoing  SMTP  {}  port {}  SSL/TLS",
                c.hostname, c.mail_ports.submissions
            ),
            format!("  User name {email} for both, 'normal password'"),
            String::new(),
            "Calendars, contacts and files:".into(),
        ];
    }
    v.extend([
        "Every app asks for the same three things:".to_string(),
        format!("  Server     {url}"),
        format!("  User name  {email}"),
        "  Password   the account's password".into(),
        String::new(),
        format!("In a browser: {url}/account  (your password, app passwords, passkeys)"),
        format!("Administration: {url}/admin"),
        String::new(),
        "Android: install DAVx5, choose 'Login with URL and user name'. Calendars and".into(),
        "  contacts then appear in the phone's own apps.".into(),
        "iPhone: Settings, Calendar (or Contacts), Accounts, Add, Other, CalDAV (or CardDAV)."
            .into(),
        "Thunderbird: Calendar, New calendar, On the network. Address book, Add CardDAV.".into(),
        "Files:".into(),
        format!("  Any WebDAV app: {url}/dav/file/{email}"),
        "  Linux: the same address, with webdavs:// (KDE) or davs:// (GNOME) instead of https://"
            .into(),
    ]);
    v
}

/// An empty folder for Stalwart's temporary files. It unpacks its web pages at every start and
/// leaves the old ones behind, which would fill /tmp (often kept in memory).
pub fn temp_dir(h: &Home) -> Result<PathBuf> {
    let d = h.root.join("stalwart").join("tmp");
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d)?;
    Ok(d)
}

/// Stalwart in recovery mode on a free loopback port, with a password only we know.
struct Temp {
    child: std::process::Child,
    port: u16,
    pass: String,
}

impl Temp {
    fn start(h: &Home, bin: &std::path::Path) -> Result<Self> {
        let conf = Service::Stalwart.config_path(h);
        std::fs::write(&conf, StalwartConfig::render(h))?;
        let port = std::net::TcpListener::bind("127.0.0.1:0")?
            .local_addr()?
            .port();
        let pass = random(24);
        let log = std::fs::File::create(h.log_dir().join("stalwart-setup.log"))?;
        let child = Command::new(bin)
            .arg("--config")
            .arg(&conf)
            // the environment of a process can only be read by its owner
            .env("TMPDIR", temp_dir(h)?)
            .env("STALWART_RECOVERY_MODE", "1")
            .env("STALWART_RECOVERY_MODE_BIND", "127.0.0.1")
            .env("STALWART_RECOVERY_MODE_PORT", port.to_string())
            .env("STALWART_RECOVERY_ADMIN", format!("admin:{pass}"))
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log)
            .spawn()
            .context("starting Stalwart")?;
        let mut t = Self { child, port, pass };
        let end = Instant::now() + Duration::from_secs(90);
        loop {
            if let Some(s) = t.child.try_wait()? {
                bail!(
                    "Stalwart stopped at once ({s}); see {}",
                    h.log_dir().join("stalwart-setup.log").display()
                );
            }
            match t.call(json!([["x:Domain/get", {"ids": []}, "0"]])) {
                Ok(_) => return Ok(t),
                Err(e) if Instant::now() > end => return Err(e),
                Err(_) => std::thread::sleep(Duration::from_millis(300)),
            }
        }
    }

    fn call(&self, calls: Value) -> Result<Vec<Value>> {
        call(self.port, "admin", &self.pass, calls)
    }

    /// Let it close its database properly.
    fn stop(mut self) -> Result<()> {
        self.interrupt();
        for _ in 0..200 {
            if self.child.try_wait()?.is_some() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        bail!("Stalwart did not stop after the setup")
    }

    fn interrupt(&self) {
        use nix::{
            sys::signal::{Signal, kill},
            unistd::Pid,
        };
        let _ = kill(Pid::from_raw(self.child.id() as i32), Signal::SIGINT);
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
