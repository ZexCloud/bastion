//! The "Containers" goal: apps in containers, described in the settings and made real through
//! [`crate::engine`]. Each app can have an address of its own, like a hosted site.

use crate::{
    config::Config,
    engine::{self, Container, Engine, EngineConfig, Run, Spec},
    ports::{Expose, Kind},
};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const LABEL: &str = "bastion.app";
const LABEL_SPEC: &str = "bastion.spec";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AppsConfig {
    pub engine: EngineConfig,
    pub apps: Vec<App>,
    /// apps that were removed without their data: which generation of it was in use
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub kept: BTreeMap<String, u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct App {
    pub name: String,
    pub image: String,
    /// address people open, empty = none
    pub hostname: String,
    /// port of its web page inside the container, 0 = no web page
    pub port: u16,
    /// port on this machine behind the proxy, chosen by Bastion
    pub host_port: u16,
    /// more ports open to everybody: `2222:22`, `53:53/udp`
    pub publish: Vec<String>,
    /// `NAME=value`
    pub env: Vec<String>,
    /// folders inside whose content is kept; `/srv/music:/music` uses a folder of this machine
    pub folders: Vec<String>,
    pub command: String,
    /// MiB, 0 = no limit
    pub memory_mb: u64,
    pub enabled: bool,
    /// counts up when data is restored, so that the old data stays untouched
    pub generation: u32,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub group: String,
}

/// An app Bastion knows how to set up.
pub struct Ready {
    pub name: &'static str,
    pub about: &'static str,
    pub image: &'static str,
    pub port: u16,
    pub folders: &'static [&'static str],
    /// `{url}` is its address, `{secret}` a new password
    pub env: &'static [&'static str],
    pub command: &'static str,
    /// what to do next
    pub note: &'static str,
}

pub const READY: [Ready; 8] = [
    Ready {
        name: "vaultwarden",
        about: "passwords, for the Bitwarden apps (written in Rust)",
        image: "vaultwarden/server:latest",
        port: 80,
        folders: &["/data"],
        env: &["DOMAIN={url}", "SIGNUPS_ALLOWED=true"],
        command: "",
        note: "Open it and create your account. Then press e here and set SIGNUPS_ALLOWED=false, or strangers can register too.",
    },
    Ready {
        name: "memos",
        about: "quick notes, like a private feed",
        image: "neosmemo/memos:stable",
        port: 5230,
        folders: &["/var/opt/memos"],
        env: &[],
        command: "",
        note: "The first account you create is the administrator, so do it right away.",
    },
    Ready {
        name: "ntfy",
        about: "push messages to your phone from scripts and apps",
        image: "binwiederhier/ntfy:latest",
        port: 80,
        folders: &["/var/cache/ntfy", "/etc/ntfy"],
        env: &[
            "NTFY_BASE_URL={url}",
            "NTFY_BEHIND_PROXY=true",
            "NTFY_CACHE_FILE=/var/cache/ntfy/cache.db",
        ],
        command: "serve",
        note: "Everybody who knows a topic's name can read it: choose names nobody guesses.",
    },
    Ready {
        name: "freshrss",
        about: "news and blogs in one place (RSS reader)",
        image: "freshrss/freshrss:latest",
        port: 80,
        folders: &["/var/www/FreshRSS/data", "/var/www/FreshRSS/extensions"],
        env: &["CRON_MIN=3,33"],
        command: "",
        note: "Open it at once: whoever comes first goes through its setup. Choose SQLite as the database.",
    },
    Ready {
        name: "linkding",
        about: "bookmarks, with tags and search",
        image: "sissbruecker/linkding:latest",
        port: 9090,
        folders: &["/etc/linkding/data"],
        env: &["LD_SUPERUSER_NAME=admin", "LD_SUPERUSER_PASSWORD={secret}"],
        command: "",
        note: "Sign in as admin; the password is LD_SUPERUSER_PASSWORD under e. Change it there in its settings.",
    },
    Ready {
        name: "actual",
        about: "household budget",
        image: "actualbudget/actual-server:latest",
        port: 5006,
        folders: &["/data"],
        env: &[],
        command: "",
        note: "Open it at once and set the server password.",
    },
    Ready {
        name: "uptime-kuma",
        about: "watches your sites and tells you when one is down (needs about 100 MB of memory)",
        image: "louislam/uptime-kuma:1",
        port: 3001,
        folders: &["/app/data"],
        env: &[],
        command: "",
        note: "Open it at once and create the administrator.",
    },
    Ready {
        name: "excalidraw",
        about: "drawing board, saves in the browser only",
        image: "excalidraw/excalidraw:latest",
        port: 80,
        folders: &[],
        env: &[],
        command: "",
        note: "Everybody who knows the address can use it, but drawings stay in each browser.",
    },
];

impl Ready {
    pub fn app(&self, name: &str, hostname: &str, url: &str) -> App {
        let secret = || {
            use rand_core::RngCore;
            let mut b = [0u8; 12];
            rand_core::OsRng.fill_bytes(&mut b);
            b.iter().map(|b| format!("{b:02x}")).collect::<String>()
        };
        App {
            name: name.into(),
            image: self.image.into(),
            hostname: hostname.into(),
            port: self.port,
            folders: self.folders.iter().map(|s| s.to_string()).collect(),
            env: self
                .env
                .iter()
                .map(|e| e.replace("{url}", url).replace("{secret}", &secret()))
                .collect(),
            command: self.command.into(),
            enabled: true,
            ..Default::default()
        }
    }
}

/// `2222:22`, `53:53/udp` or `8000` → (port here, port inside, udp)
pub fn parse_port(s: &str) -> Result<(u16, u16, bool)> {
    let (p, proto) = s.trim().split_once('/').unwrap_or((s.trim(), "tcp"));
    let udp = match proto {
        "tcp" => false,
        "udp" => true,
        _ => bail!("'{s}': after the slash comes tcp or udp"),
    };
    let (a, b) = p.split_once(':').unwrap_or((p, p));
    let n = |x: &str| x.parse::<u16>().ok().filter(|n| *n != 0);
    match (n(a), n(b)) {
        (Some(a), Some(b)) => Ok((a, b, udp)),
        _ => bail!("'{s}' is not a port like 2222:22 or 53:53/udp"),
    }
}

/// Split like a shell does, for simple quotes.
pub fn words(s: &str) -> Vec<String> {
    let (mut out, mut cur, mut quote, mut any) = (vec![], String::new(), None, false);
    for c in s.chars() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (None, '"' | '\'') => {
                quote = Some(c);
                any = true;
            }
            (None, c) if c.is_whitespace() => {
                if any || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            _ => cur.push(c),
        }
    }
    if any || !cur.is_empty() {
        out.push(cur);
    }
    out
}

impl App {
    pub fn container(&self) -> String {
        format!("bastion-{}", self.name)
    }

    pub fn row(&self) -> String {
        format!("app-{}", self.name)
    }

    /// (volume or folder here, folder inside, is it a volume of ours)
    pub fn mounts(&self) -> Vec<(String, String, bool)> {
        self.folders
            .iter()
            .map(|f| match f.split_once(':') {
                Some((here, inside)) => (here.to_string(), inside.to_string(), false),
                None => {
                    let slug: String = f
                        .trim_matches('/')
                        .chars()
                        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
                        .collect();
                    let g = match self.generation {
                        0 => String::new(),
                        g => format!("-g{g}"),
                    };
                    (format!("bastion-{}-{slug}{g}", self.name), f.clone(), true)
                }
            })
            .collect()
    }

    pub fn validate(&self) -> Result<()> {
        let fine = self.name.len() >= 2
            && self.name.len() <= 40
            && self.name.starts_with(|c: char| c.is_ascii_alphanumeric())
            && self
                .name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
        if !fine {
            bail!("the name needs 2 to 40 small letters, digits or -");
        }
        let (n, t) = engine::split_image(&self.image);
        let ok = |s: &str| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "./-_:@".contains(c))
        };
        if !ok(&n) || !ok(&t) || n.starts_with(['/', '-', '.']) || n.contains("..") {
            bail!("the image looks like name:version, e.g. traefik/whoami:latest");
        }
        if !self.hostname.is_empty() && self.port == 0 {
            bail!("for an address, say which port its web page is on inside the container");
        }
        let mut seen = vec![];
        for p in &self.publish {
            let (here, _, udp) = parse_port(p)?;
            if seen.contains(&(here, udp)) {
                bail!("port {here} is listed twice");
            }
            seen.push((here, udp));
        }
        for e in &self.env {
            if !e
                .split_once('=')
                .is_some_and(|(k, _)| !k.is_empty() && !k.contains(char::is_whitespace))
            {
                bail!("'{e}' must look like NAME=value");
            }
        }
        for f in &self.folders {
            let (here, inside) = f.split_once(':').unwrap_or(("/", f));
            if !here.starts_with('/')
                || !inside.starts_with('/')
                || inside == "/"
                || inside.contains(':')
            {
                bail!("'{f}' must be a full path, e.g. /data or /srv/music:/music");
            }
            // giving these away means giving away the machine
            let real = std::fs::canonicalize(here).unwrap_or_else(|_| here.into());
            let secret = [
                "/etc", "/root", "/proc", "/sys", "/dev", "/boot", "/var/run", "/run",
            ];
            if f.contains(':')
                && (real == std::path::Path::new("/") || secret.iter().any(|s| real.starts_with(s)))
            {
                bail!("{here} gives the app control over this machine; use another folder");
            }
        }
        Ok(())
    }

    pub fn spec(&self) -> Spec {
        let mut ports = vec![];
        if self.port != 0 && self.host_port != 0 {
            // only for the proxy: Docker opens ports past the firewall
            ports.push(("127.0.0.1".to_string(), self.host_port, self.port, false));
        }
        for (here, inside, udp) in self.publish.iter().filter_map(|p| parse_port(p).ok()) {
            ports.push((String::new(), here, inside, udp));
        }
        let mut s = Spec {
            name: self.container(),
            image: self.image.clone(),
            command: words(&self.command),
            env: self.env.clone(),
            ports,
            mounts: self.mounts().into_iter().map(|(a, b, _)| (a, b)).collect(),
            memory: self.memory_mb << 20,
            labels: BTreeMap::new(),
        };
        use sha2::{Digest, Sha256};
        let sum = Sha256::digest(format!("{s:?}"));
        let short: String = sum.iter().take(8).map(|b| format!("{b:02x}")).collect();
        s.labels.insert(LABEL.into(), self.name.clone());
        s.labels.insert(LABEL_SPEC.into(), short);
        s
    }
}

/// The container of an app, if there is one. One of the same name that is not ours is an error.
fn own<'a>(have: &'a [Container], app: &App) -> Result<Option<&'a Container>> {
    match have.iter().find(|c| c.name == app.container()) {
        Some(c) if c.labels.get(LABEL) != Some(&app.name) => {
            bail!(
                "there is a container '{}' that Bastion did not make",
                c.name
            )
        }
        c => Ok(c),
    }
}

/// Make the app as described: download, (re)create, start or stop. Returns what was done.
pub fn apply(cfg: &Config, app: &App) -> Result<String> {
    app.validate()?;
    let e = engine::open(&cfg.containers.engine)?;
    let have = e.list()?;
    let now = own(&have, app)?;
    if !app.enabled {
        if let Some(c) = now.filter(|c| c.run != Run::Stopped) {
            e.stop(&c.name)?;
        }
        return Ok(format!("{} is stopped", app.name));
    }
    let spec = app.spec();
    if let Some(c) = now
        && c.labels.get(LABEL_SPEC) == spec.labels.get(LABEL_SPEC)
    {
        e.start(&c.name)?;
        return Ok(format!("{} is running", app.name));
    }
    if e.image_id(&app.image)?.is_none() {
        e.pull(&app.image)?;
    }
    replace(&*e, &spec, now)?;
    Ok(format!("{} is running", app.name))
}

/// Put a new container in the place of the old one, or the old one back when the new one dies.
fn replace(e: &dyn Engine, spec: &Spec, old: Option<&Container>) -> Result<()> {
    let aside = format!("{}-old", spec.name);
    if let Some(o) = old {
        // left over from an update that was cut short
        if e.list()?.iter().any(|c| c.name == aside) {
            e.remove(&aside)?;
        }
        e.stop(&o.name)?;
        e.rename(&o.name, &aside)?;
    }
    let made = (|| {
        e.create(spec)?;
        e.start(&spec.name)?;
        // a wrong setting shows within seconds
        for _ in 0..6 {
            std::thread::sleep(std::time::Duration::from_millis(500));
            let c = e.list()?.into_iter().find(|c| c.name == spec.name);
            if c.is_none_or(|c| c.run != Run::Running) {
                let l = e.logs(&spec.name, 5).unwrap_or_default();
                bail!("it stopped right after the start: {}", l.join(" · "));
            }
        }
        Ok(())
    })();
    match (made, old) {
        (Ok(()), Some(_)) => e.remove(&aside),
        (Ok(()), None) => Ok(()),
        (Err(err), Some(o)) => {
            let _ = e.remove(&spec.name);
            e.rename(&aside, &spec.name)?;
            if o.run == Run::Running {
                e.start(&spec.name)?;
            }
            Err(err.context("kept the version from before"))
        }
        (Err(err), None) => {
            let _ = e.remove(&spec.name);
            Err(err)
        }
    }
}

/// Fetch the newest image and move to it. The data stays.
pub fn update(cfg: &Config, app: &App) -> Result<String> {
    let e = engine::open(&cfg.containers.engine)?;
    e.pull(&app.image)?;
    let new = e.image_id(&app.image)?;
    let have = e.list()?;
    match own(&have, app)? {
        Some(c) if Some(&c.image_id) == new.as_ref() => Ok(format!("{} is up to date", app.name)),
        c if app.enabled => {
            replace(&*e, &app.spec(), c)?;
            Ok(format!("{} is updated", app.name))
        }
        // made anew at the next start
        c => {
            if let Some(c) = c {
                e.remove(&c.name)?;
            }
            Ok(format!("{} is updated and still stopped", app.name))
        }
    }
}

/// Take the container away, and its data only when asked to.
pub fn remove(cfg: &Config, app: &App, data: bool) -> Result<String> {
    let e = engine::open(&cfg.containers.engine)?;
    let have = e.list()?;
    if let Some(c) = own(&have, app)? {
        e.stop(&c.name)?;
        e.remove(&c.name)?;
    }
    if !data {
        return Ok(format!("{} is removed, its data is kept", app.name));
    }
    for g in 0..=app.generation {
        let a = App {
            generation: g,
            ..app.clone()
        };
        for (v, _, ours) in a.mounts() {
            if ours {
                e.remove_volume(&v)?;
            }
        }
    }
    Ok(format!("{} and its data are removed", app.name))
}

/// Rows on the Ports tab: the name, HTTPS and the proxy follow from them.
pub fn sync_rows(cfg: &mut Config) {
    let apps = cfg.containers.apps.clone();
    let want = |e: &Expose| {
        apps.iter()
            .any(|a| a.row() == e.name && !a.hostname.is_empty())
    };
    // only rows made here look like this
    cfg.ports.retain(|e| {
        want(e)
            || !(e.name.starts_with("app-")
                && e.kind == Kind::Web
                && e.target.starts_with("127.0.0.1:")
                && e.auto)
    });
    for a in apps.iter().filter(|a| !a.hostname.is_empty()) {
        let target = format!("127.0.0.1:{}", a.host_port);
        match cfg.ports.iter_mut().find(|e| e.name == a.row()) {
            Some(e) => {
                e.target = target;
                e.hostname = a.hostname.clone();
                e.enabled = a.enabled;
            }
            None => cfg.ports.push(Expose {
                name: a.row(),
                kind: Kind::Web,
                public_port: 0,
                target,
                hostname: a.hostname.clone(),
                enabled: a.enabled,
                auto: true,
                until: 0,
                site: Default::default(),
                group: a.group.clone(),
            }),
        }
    }
}

/// Forget an app. Its data, if it stays, is found again by an app of the same name.
pub fn forget(cfg: &mut Config, name: &str, data_gone: bool) {
    let c = &mut cfg.containers;
    if let Some(a) = c.apps.iter().find(|a| a.name == name) {
        c.kept.insert(name.to_string(), a.generation);
    }
    if data_gone {
        c.kept.remove(name);
    }
    c.apps.retain(|a| a.name != name);
    sync_rows(cfg);
}

/// A port of this machine for the proxy to talk to.
pub fn free_port(cfg: &Config) -> Result<u16> {
    (8930..9930)
        .find(|p| {
            !cfg.containers.apps.iter().any(|a| a.host_port == *p)
                && !cfg
                    .ports
                    .iter()
                    .any(|e| e.target.ends_with(&format!(":{p}")))
                && std::net::TcpListener::bind(("127.0.0.1", *p)).is_ok()
        })
        .context("no free port left")
}

/// Everything about the containers right now, for the screen and the health checks.
#[derive(Clone, Debug, Default)]
pub struct Seen {
    pub engine: String,
    pub error: String,
    pub all: Vec<Container>,
    pub memory: BTreeMap<String, u64>,
}

impl Seen {
    pub fn of(&self, app: &App) -> Option<&Container> {
        self.all.iter().find(|c| c.name == app.container())
    }
}

pub fn look(c: &EngineConfig, memory: bool) -> Seen {
    let mut s = Seen::default();
    let r = (|| -> Result<()> {
        let e = engine::open(c)?;
        s.engine = e.hello()?;
        s.all = e.list()?;
        if memory {
            for c in s.all.iter().filter(|c| c.run == Run::Running) {
                s.memory
                    .extend(e.memory(&c.name).map(|m| (c.name.clone(), m)));
            }
        }
        Ok(())
    })();
    if let Err(e) = r {
        s.error = format!("{e:#}");
    }
    s
}

pub fn problems(cfg: &Config) -> Vec<String> {
    let apps: Vec<&App> = cfg.containers.apps.iter().filter(|a| a.enabled).collect();
    if apps.is_empty() {
        return vec![];
    }
    let s = look(&cfg.containers.engine, false);
    if !s.error.is_empty() {
        return vec![format!("your apps are down: {}", s.error)];
    }
    apps.into_iter()
        .filter_map(|a| match s.of(a) {
            Some(c) if c.run == Run::Running && !c.status.contains("unhealthy") => None,
            Some(c) => Some(format!(
                "app {}: {} (Containers, l shows its log)",
                a.name, c.status
            )),
            None => Some(format!(
                "app {}: its container is gone (Containers, space twice makes it anew)",
                a.name
            )),
        })
        .collect()
}

// ---------------------------------------------------------------- backup

/// Save the data of all apps into `dir`. Each is stopped for the moment, so that nothing is
/// written halfway; its settings are in Bastion's own.
pub fn save_all(cfg: &Config, dir: &std::path::Path) -> Result<()> {
    let e = engine::open(&cfg.containers.engine)?;
    let have = e.list()?;
    for a in &cfg.containers.apps {
        let Some(c) = own(&have, a)? else { continue };
        let ours: Vec<_> = a.mounts().into_iter().filter(|m| m.2).collect();
        if ours.is_empty() {
            continue;
        }
        let up = c.run != Run::Stopped;
        if up {
            e.stop(&c.name)?;
        }
        let r = (|| {
            for (i, (_, inside, _)) in ours.iter().enumerate() {
                e.save_dir(&c.name, inside, &dir.join(format!("{}-{i}.tar", a.name)))?;
            }
            Ok::<_, anyhow::Error>(())
        })();
        if up {
            e.start(&c.name)?;
        }
        r.with_context(|| a.name.clone())?;
    }
    Ok(())
}

/// Make the apps anew with the data in `dir`. Old data stays in its volumes, unused.
pub fn load_all(cfg: &mut Config, dir: &std::path::Path) -> Result<()> {
    let engine_cfg = cfg.containers.engine.clone();
    let e = engine::open(&engine_cfg)?;
    e.hello()?;
    for a in &mut cfg.containers.apps {
        // not in this backup (or without data): nothing to bring back
        let has_data = a.mounts().iter().any(|m| m.2);
        if has_data && !dir.join(format!("{}-0.tar", a.name)).exists() {
            continue;
        }
        a.generation += 1;
        let have = e.list()?;
        let old = own(&have, a)?;
        if e.image_id(&a.image)?.is_none() {
            e.pull(&a.image)?;
        }
        if let Some(c) = old {
            e.stop(&c.name)?;
            e.remove(&c.name)?;
        }
        e.create(&a.spec())?;
        let ours: Vec<_> = a.mounts().into_iter().filter(|m| m.2).collect();
        for (i, (_, inside, _)) in ours.iter().enumerate() {
            let f = dir.join(format!("{}-{i}.tar", a.name));
            if f.exists() {
                e.load_dir(&a.container(), inside, &f)
                    .with_context(|| a.name.clone())?;
            }
        }
        if a.enabled {
            e.start(&a.container())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, path::Path};

    /// Another engine than Docker: a list in memory. Images called `bad` stop at once.
    #[derive(Default)]
    struct Other(RefCell<Vec<Container>>);

    impl Other {
        fn names(&self) -> Vec<(String, String, Run)> {
            let v = self.0.borrow();
            v.iter()
                .map(|c| (c.name.clone(), c.image.clone(), c.run))
                .collect()
        }
        fn with(&self, name: &str, f: impl Fn(&mut Container)) -> Result<()> {
            let mut v = self.0.borrow_mut();
            f(v.iter_mut().find(|c| c.name == name).context("gone")?);
            Ok(())
        }
    }

    impl Engine for Other {
        fn hello(&self) -> Result<String> {
            Ok("Other 1".into())
        }
        fn list(&self) -> Result<Vec<Container>> {
            Ok(self.0.borrow().clone())
        }
        fn pull(&self, _: &str) -> Result<()> {
            Ok(())
        }
        fn image_id(&self, i: &str) -> Result<Option<String>> {
            Ok(Some(i.into()))
        }
        fn create(&self, s: &Spec) -> Result<()> {
            let mut v = self.0.borrow_mut();
            if v.iter().any(|c| c.name == s.name) {
                bail!("name taken");
            }
            v.push(Container {
                name: s.name.clone(),
                image: s.image.clone(),
                image_id: s.image.clone(),
                run: Run::Stopped,
                status: String::new(),
                labels: s.labels.clone(),
            });
            Ok(())
        }
        fn start(&self, n: &str) -> Result<()> {
            self.with(n, |c| {
                c.run = if c.image == "bad" {
                    Run::Stopped
                } else {
                    Run::Running
                }
            })
        }
        fn stop(&self, n: &str) -> Result<()> {
            self.with(n, |c| c.run = Run::Stopped)
        }
        fn rename(&self, n: &str, to: &str) -> Result<()> {
            self.with(n, |c| c.name = to.into())
        }
        fn remove(&self, n: &str) -> Result<()> {
            self.0.borrow_mut().retain(|c| c.name != n);
            Ok(())
        }
        fn remove_volume(&self, _: &str) -> Result<()> {
            Ok(())
        }
        fn logs(&self, _: &str, _: usize) -> Result<Vec<String>> {
            Ok(vec!["no database".into()])
        }
        fn memory(&self, _: &str) -> Option<u64> {
            None
        }
        fn save_dir(&self, _: &str, _: &str, _: &Path) -> Result<()> {
            Ok(())
        }
        fn load_dir(&self, _: &str, _: &str, _: &Path) -> Result<()> {
            Ok(())
        }
        fn tidy(&self) -> Result<u64> {
            Ok(0)
        }
        fn shell(&self, _: &str) -> Option<String> {
            None
        }
    }

    #[test]
    fn a_bad_version_gives_way_to_the_old_one_on_any_engine() {
        let e = Other::default();
        let app = |image: &str| App {
            name: "notes".into(),
            image: image.into(),
            enabled: true,
            ..Default::default()
        };
        let old = |e: &Other| e.0.borrow().first().cloned();
        replace(&e, &app("v1").spec(), None).unwrap();
        let running = |i: &str| vec![("bastion-notes".to_string(), i.to_string(), Run::Running)];
        assert_eq!(e.names(), running("v1"));
        replace(&e, &app("v2").spec(), old(&e).as_ref()).unwrap();
        assert_eq!(e.names(), running("v2"));
        let err = replace(&e, &app("bad").spec(), old(&e).as_ref()).unwrap_err();
        assert!(format!("{err:#}").contains("no database"), "{err:#}");
        assert_eq!(e.names(), running("v2"), "the one from before runs again");
        // somebody else's container of that name is not touched
        e.with("bastion-notes", |c| c.labels.clear()).unwrap();
        assert!(own(&e.list().unwrap(), &app("v3")).is_err());
    }
}
