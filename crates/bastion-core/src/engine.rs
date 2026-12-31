//! What Bastion needs from a program that runs containers, and Docker as the first such program.
//!
//! Everything else goes through [`Engine`]. Another program that speaks Docker's API needs only
//! another `socket` in the settings; one that does not needs an `impl Engine` and a line in [`open`].

use crate::http;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::Path};

pub const DEFAULT_SOCKET: &str = "/var/run/docker.sock";

/// Which program, and where to find it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct EngineConfig {
    /// `docker`, also for everything that speaks its API
    pub kind: String,
    pub socket: String,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            kind: "docker".into(),
            socket: DEFAULT_SOCKET.into(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Run {
    Running,
    Stopped,
    /// starts and dies again and again
    Restarting,
}

#[derive(Clone, Debug)]
pub struct Container {
    pub name: String,
    pub image: String,
    /// the exact image it was made from
    pub image_id: String,
    pub run: Run,
    /// in the engine's words: `Up 3 hours (healthy)`
    pub status: String,
    pub labels: BTreeMap<String, String>,
}

/// A container to be made.
#[derive(Clone, Debug, Default, Hash)]
pub struct Spec {
    pub name: String,
    pub image: String,
    pub command: Vec<String>,
    pub env: Vec<String>,
    /// address on this machine, port on this machine, port inside, udp
    pub ports: Vec<(String, u16, u16, bool)>,
    /// volume name or folder of this machine, folder inside
    pub mounts: Vec<(String, String)>,
    /// bytes, 0 = no limit
    pub memory: u64,
    pub labels: BTreeMap<String, String>,
}

pub trait Engine: Send {
    /// Name and version, for people. Fails when it cannot be used, and says what to do.
    fn hello(&self) -> Result<String>;
    fn list(&self) -> Result<Vec<Container>>;
    fn pull(&self, image: &str) -> Result<()>;
    /// `None` = it is not on this machine
    fn image_id(&self, image: &str) -> Result<Option<String>>;
    fn create(&self, s: &Spec) -> Result<()>;
    fn start(&self, name: &str) -> Result<()>;
    fn stop(&self, name: &str) -> Result<()>;
    fn rename(&self, name: &str, to: &str) -> Result<()>;
    /// Volumes stay.
    fn remove(&self, name: &str) -> Result<()>;
    fn remove_volume(&self, volume: &str) -> Result<()>;
    fn logs(&self, name: &str, lines: usize) -> Result<Vec<String>>;
    /// bytes in use
    fn memory(&self, name: &str) -> Option<u64>;
    /// Pack a folder of a container, running or not, into a tar file.
    fn save_dir(&self, name: &str, dir: &str, to: &Path) -> Result<()>;
    /// The reverse; the container has to exist, but need not run.
    fn load_dir(&self, name: &str, dir: &str, from: &Path) -> Result<()>;
    /// Remove images nothing uses. Returns the bytes freed.
    fn tidy(&self) -> Result<u64>;
    /// A command line that opens a shell inside.
    fn shell(&self, name: &str) -> Option<String>;
}

pub fn open(c: &EngineConfig) -> Result<Box<dyn Engine>> {
    match c.kind.as_str() {
        "docker" => Ok(Box::new(Docker {
            socket: c.socket.trim_start_matches("unix://").to_string(),
        })),
        k => bail!("unknown container engine '{k}'"),
    }
}

/// Docker's API over its local socket.
struct Docker {
    socket: String,
}

/// `name` and `tag` the way the API wants them: `ghcr.io/a/b:1` → (`ghcr.io/a/b`, `1`).
pub fn split_image(image: &str) -> (String, String) {
    if let Some((n, d)) = image.split_once('@') {
        return (n.into(), d.into());
    }
    match image.rsplit_once(':') {
        // a colon before a slash belongs to a port: localhost:5000/app
        Some((n, t)) if !t.contains('/') => (n.into(), t.into()),
        _ => (image.into(), "latest".into()),
    }
}

/// Without a terminal, output comes in frames: stream, 3 zeros, length (4 bytes), text.
pub fn unframe(raw: &[u8]) -> String {
    let mut out = vec![];
    let mut at = raw;
    while at.len() >= 8 && at[0] <= 2 && at[1..4] == [0, 0, 0] {
        let n = u32::from_be_bytes([at[4], at[5], at[6], at[7]]) as usize;
        let end = (8 + n).min(at.len());
        out.extend_from_slice(&at[8..end]);
        at = &at[end..];
    }
    // with a terminal there are no frames
    out.extend_from_slice(at);
    String::from_utf8_lossy(&out).into_owned()
}

impl Docker {
    fn ask(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        more: &str,
    ) -> Result<http::Resp> {
        self.reachable()?;
        let b = body.map(Value::to_string);
        http::request_with(
            method,
            &format!("http://docker{path}"),
            &[("Content-Type", "application/json"), ("Expect", "")],
            b.as_deref(),
            &format!("unix-socket = {}\n{more}", http::quote(&self.socket)),
        )
        .context("Docker does not answer")
    }

    fn reachable(&self) -> Result<()> {
        use std::io::ErrorKind::*;
        match std::os::unix::net::UnixStream::connect(&self.socket) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == PermissionDenied => bail!(
                "this user may not use Docker. Run `sudo usermod -aG docker $USER`, then log out and in again"
            ),
            Err(e) if matches!(e.kind(), NotFound | ConnectionRefused) => {
                if self.socket != DEFAULT_SOCKET {
                    bail!("nothing answers at {}", self.socket)
                }
                if installed() {
                    bail!("Docker is installed, but not running")
                }
                bail!("Docker is not installed")
            }
            Err(e) => bail!("{}: {e}", self.socket),
        }
    }

    /// Complain in Docker's own words.
    fn call(&self, method: &str, path: &str, body: Option<&Value>, more: &str) -> Result<Value> {
        let r = self.ask(method, path, body, more)?;
        let v: Value = serde_json::from_str(&r.body).unwrap_or(Value::Null);
        // 304: it is so already
        if r.ok() || r.status == 304 {
            return Ok(v);
        }
        match v["message"].as_str() {
            Some(m) => bail!("{}", m.trim()),
            None => bail!("Docker answered HTTP {}", r.status),
        }
    }
}

fn installed() -> bool {
    ["/usr/bin", "/usr/sbin", "/usr/local/bin", "/sbin"]
        .iter()
        .any(|d| Path::new(d).join("dockerd").exists())
}

const LONG: &str = "max-time = 0\n";

impl Engine for Docker {
    fn hello(&self) -> Result<String> {
        let v = self.call("GET", "/version", None, "max-time = 5\n")?;
        let name = v["Platform"]["Name"]
            .as_str()
            .filter(|n| !n.is_empty() && !n.starts_with("Docker"))
            .unwrap_or("Docker");
        Ok(format!("{name} {}", v["Version"].as_str().unwrap_or("?")))
    }

    fn list(&self) -> Result<Vec<Container>> {
        let v = self.call("GET", "/containers/json?all=1", None, "max-time = 10\n")?;
        let t = |c: &Value, k: &str| c[k].as_str().unwrap_or("").to_string();
        let mut out: Vec<Container> = v
            .as_array()
            .into_iter()
            .flatten()
            .map(|c| Container {
                name: c["Names"][0]
                    .as_str()
                    .unwrap_or("")
                    .trim_start_matches('/')
                    .to_string(),
                image: t(c, "Image"),
                image_id: t(c, "ImageID"),
                run: match c["State"].as_str() {
                    Some("running") => Run::Running,
                    Some("restarting") => Run::Restarting,
                    _ => Run::Stopped,
                },
                status: t(c, "Status"),
                labels: serde_json::from_value(c["Labels"].clone()).unwrap_or_default(),
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    fn pull(&self, image: &str) -> Result<()> {
        let (n, t) = split_image(image);
        let r = self.ask(
            "POST",
            &format!(
                "/images/create?fromImage={}&tag={}",
                http::enc(&n),
                http::enc(&t)
            ),
            None,
            LONG,
        )?;
        // progress as one JSON object per line; an error may come after "200 OK"
        let bad = r.body.lines().rev().find_map(|l| {
            let v: Value = serde_json::from_str(l).ok()?;
            v["error"]
                .as_str()
                .or(v["message"].as_str())
                .map(String::from)
        });
        match bad {
            Some(e) => bail!("downloading {image}: {e}"),
            None if !r.ok() => bail!("downloading {image}: HTTP {}", r.status),
            None => Ok(()),
        }
    }

    fn image_id(&self, image: &str) -> Result<Option<String>> {
        let r = self.ask("GET", &format!("/images/{image}/json"), None, "")?;
        if r.status == 404 {
            return Ok(None);
        }
        let v: Value = serde_json::from_str(&r.body)?;
        Ok(v["Id"].as_str().map(String::from))
    }

    fn create(&self, s: &Spec) -> Result<()> {
        let mut exposed = serde_json::Map::new();
        let mut bound = serde_json::Map::new();
        for (ip, host, inside, udp) in &s.ports {
            let k = format!("{inside}/{}", if *udp { "udp" } else { "tcp" });
            exposed.insert(k.clone(), json!({}));
            let list = bound.entry(k).or_insert_with(|| json!([]));
            if let Some(l) = list.as_array_mut() {
                l.push(json!({"HostIp": ip, "HostPort": host.to_string()}));
            }
        }
        let binds: Vec<String> = s.mounts.iter().map(|(a, b)| format!("{a}:{b}")).collect();
        let mut body = json!({
            "Image": s.image,
            "Env": s.env,
            "Labels": s.labels,
            "ExposedPorts": exposed,
            "HostConfig": {
                "PortBindings": bound,
                "Binds": binds,
                "Memory": s.memory,
                // back after a reboot, unless it was stopped on purpose
                "RestartPolicy": {"Name": "unless-stopped"},
                // otherwise a chatty app fills the disk
                "LogConfig": {"Type": "json-file", "Config": {"max-size": "5m", "max-file": "2"}},
            },
        });
        if !s.command.is_empty() {
            body["Cmd"] = json!(s.command);
        }
        self.call(
            "POST",
            &format!("/containers/create?name={}", http::enc(&s.name)),
            Some(&body),
            "",
        )
        .map(|_| ())
    }

    fn start(&self, name: &str) -> Result<()> {
        self.call("POST", &format!("/containers/{name}/start"), None, LONG)
            .map(|_| ())
    }

    fn stop(&self, name: &str) -> Result<()> {
        self.call("POST", &format!("/containers/{name}/stop?t=20"), None, LONG)
            .map(|_| ())
    }

    fn rename(&self, name: &str, to: &str) -> Result<()> {
        self.call(
            "POST",
            &format!("/containers/{name}/rename?name={}", http::enc(to)),
            None,
            "",
        )
        .map(|_| ())
    }

    fn remove(&self, name: &str) -> Result<()> {
        self.call("DELETE", &format!("/containers/{name}?force=1"), None, LONG)
            .map(|_| ())
    }

    fn remove_volume(&self, volume: &str) -> Result<()> {
        let r = self.ask("DELETE", &format!("/volumes/{volume}"), None, "")?;
        if !r.ok() && r.status != 404 {
            bail!(
                "the data in {volume} could not be removed (HTTP {})",
                r.status
            );
        }
        Ok(())
    }

    fn logs(&self, name: &str, lines: usize) -> Result<Vec<String>> {
        if !self.list()?.iter().any(|c| c.name == name) {
            bail!("it has no container, so there is no log");
        }
        // the frames are not text, so they have to go through a file
        let tmp = std::env::temp_dir().join(format!(
            "bastion-log-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let r = self.ask(
            "GET",
            &format!("/containers/{name}/logs?stdout=1&stderr=1&tail={lines}"),
            None,
            &format!("fail\noutput = {}\n", http::quote(&tmp.to_string_lossy())),
        );
        let raw = std::fs::read(&tmp).unwrap_or_default();
        let _ = std::fs::remove_file(&tmp);
        r?;
        Ok(unframe(&raw)
            .lines()
            .map(|l| {
                crate::service::strip_ansi(l)
                    .chars()
                    .filter(|c| !c.is_control())
                    .collect()
            })
            .collect())
    }

    fn memory(&self, name: &str) -> Option<u64> {
        let v = self
            .call(
                "GET",
                &format!("/containers/{name}/stats?stream=false&one-shot=true"),
                None,
                "max-time = 5\n",
            )
            .ok()?;
        let m = &v["memory_stats"];
        // the file cache can be dropped at any time
        let cache = m["stats"]["inactive_file"].as_u64().unwrap_or(0);
        Some(m["usage"].as_u64()?.saturating_sub(cache))
    }

    fn save_dir(&self, name: &str, dir: &str, to: &Path) -> Result<()> {
        self.ask(
            "GET",
            &format!("/containers/{name}/archive?path={}", http::enc(dir)),
            None,
            &format!(
                "{LONG}fail\noutput = {}\n",
                http::quote(&to.to_string_lossy())
            ),
        )
        .map(|_| ())
    }

    fn load_dir(&self, name: &str, dir: &str, from: &Path) -> Result<()> {
        // the archive holds the folder itself, so it goes into the one above
        let parent = Path::new(dir)
            .parent()
            .map_or("/".into(), |p| p.to_string_lossy().into_owned());
        let r = self.ask(
            "PUT",
            &format!("/containers/{name}/archive?path={}", http::enc(&parent)),
            None,
            &format!(
                "{LONG}upload-file = {}\n",
                http::quote(&from.to_string_lossy())
            ),
        )?;
        if !r.ok() {
            bail!("putting the data back: HTTP {} {}", r.status, r.body.trim());
        }
        Ok(())
    }

    fn tidy(&self) -> Result<u64> {
        // dangling=false: all without a container, not only those without a name
        let f = http::enc(r#"{"dangling":["false"]}"#);
        let v = self.call("POST", &format!("/images/prune?filters={f}"), None, LONG)?;
        Ok(v["SpaceReclaimed"].as_u64().unwrap_or(0))
    }

    fn shell(&self, name: &str) -> Option<String> {
        Some(format!(
            "docker -H 'unix://{}' exec -it '{name}' sh -c 'command -v bash >/dev/null && exec bash || exec sh'",
            self.socket
        ))
    }
}

/// Install Docker with the system's own packages, start it, and let this user use it.
pub fn install_docker(how: crate::selfupdate::Priv) -> Result<String> {
    if crate::helper::active() {
        return crate::helper::ask(crate::helper::Job::Docker, how);
    }
    let user = if crate::selfupdate::uid() == 0 {
        String::new()
    } else {
        std::env::var("USER").unwrap_or_default()
    };
    install_docker_for(&user, how)
}

/// `user` may use it from then on.
pub(crate) fn install_docker_for(user: &str, how: crate::selfupdate::Priv) -> Result<String> {
    let script = r#"set -e
if ! command -v dockerd >/dev/null 2>&1 && [ ! -x /usr/sbin/dockerd ]; then
  if command -v apt-get >/dev/null; then
    export DEBIAN_FRONTEND=noninteractive; apt-get update -q; apt-get install -y -q docker.io
  elif command -v pacman >/dev/null; then pacman -S --noconfirm --needed docker
  elif command -v dnf >/dev/null; then dnf install -y moby-engine || dnf install -y docker
  elif command -v zypper >/dev/null; then zypper --non-interactive install docker
  elif command -v apk >/dev/null; then apk add docker
  else echo "no package manager known to Bastion; install Docker yourself" >&2; exit 1; fi
fi
if [ -d /run/systemd/system ]; then systemctl enable --now docker
elif command -v rc-service >/dev/null; then rc-update add docker default; rc-service docker start
fi
[ -z "$1" ] || usermod -aG docker "$1""#;
    let args: Vec<std::ffi::OsString> = vec![
        "sh".into(),
        "-c".into(),
        script.into(),
        "bastion-docker".into(),
        user.into(),
    ];
    crate::selfupdate::sudo_run(&args, how).context("installing Docker")?;
    Ok(if user.is_empty() {
        "Docker is ready".into()
    } else if user == crate::account::NAME {
        "Docker is ready: close Bastion and open it again to use it".into()
    } else {
        format!("Docker is ready; log out and in again, so that {user} may use it")
    })
}
