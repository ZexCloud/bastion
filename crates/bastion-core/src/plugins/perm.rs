//! What a plugin may do, as the user agreed to it.

use anyhow::{Result, bail};
use std::{path::PathBuf, str::FromStr};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Perm {
    /// `*`, `*.example.org`, `example.org`, `localhost:8080`
    Net(String),
    Read(PathBuf),
    Write(PathBuf),
    /// a program and the arguments it has to start with; `*` = all
    Run(Vec<String>),
    Service,
    Publish,
    Open,
}

impl FromStr for Perm {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        if s.chars().any(char::is_control) || s.len() > 300 {
            bail!("unreadable permission");
        }
        let (what, rest) = s.split_once(':').unwrap_or((s, ""));
        let path = || -> Result<PathBuf> {
            let p = PathBuf::from(rest);
            if !p.is_absolute() || p.components().any(|c| c == std::path::Component::ParentDir) {
                bail!("permission '{s}': the path must be a full one");
            }
            Ok(p)
        };
        Ok(match what {
            "net" => {
                let r = rest.to_ascii_lowercase();
                let name = r.strip_prefix("*.").unwrap_or(&r);
                if r != "*"
                    && (name.is_empty()
                        || !name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"-.:[]".contains(&b)))
                {
                    bail!("permission '{s}': name a host, like net:api.example.org");
                }
                Self::Net(r)
            }
            "read" => Self::Read(path()?),
            "write" => Self::Write(path()?),
            "run" => {
                let w: Vec<String> = rest.split_whitespace().map(String::from).collect();
                if w.is_empty() {
                    bail!("permission '{s}': name a program, like run:systemctl status");
                }
                Self::Run(w)
            }
            "service" if rest.is_empty() => Self::Service,
            "publish" if rest.is_empty() => Self::Publish,
            "open" if rest.is_empty() => Self::Open,
            _ => bail!("unknown permission '{s}'"),
        })
    }
}

/// Programs that are a way to do anything.
const ANY: [&str; 14] = [
    "*",
    "sh",
    "bash",
    "zsh",
    "dash",
    "env",
    "sudo",
    "su",
    "python",
    "python3",
    "perl",
    "docker",
    "systemd-run",
    "ssh",
];

impl Perm {
    /// In plain words, and whether to think twice.
    pub fn words(&self, root: bool) -> (String, bool) {
        let who = if root { " as root" } else { "" };
        match self {
            Self::Net(h) if h == "*" => (
                "talk to any address, on the internet and in your network".into(),
                true,
            ),
            Self::Net(h) => match h.strip_prefix("*.") {
                Some(d) => (format!("talk to {d} and every name below it"), false),
                None => (format!("talk to {h}"), false),
            },
            Self::Read(p) => (
                format!("read {}{who}", p.display()),
                p.components().count() < 3,
            ),
            Self::Write(p) => (
                format!("read, change and delete {}{who}", p.display()),
                true,
            ),
            Self::Run(w) if w[0] == "*" => (
                format!("run any program{who}, which means: do anything"),
                true,
            ),
            Self::Run(w) if w.len() == 1 && ANY.contains(&w[0].as_str()) => {
                (format!("run {}{who}, which means: do anything", w[0]), true)
            }
            Self::Run(w) if w[0].starts_with("./") => {
                (format!("run programs it downloads ({}){who}", w[0]), true)
            }
            Self::Run(w) if w[0] == "sudo" => (
                format!("run \"{}\" (you type the password)", w.join(" ")),
                true,
            ),
            Self::Run(w) => (format!("run \"{}\"{who}", w.join(" ")), root),
            Self::Service => (
                "keep those programs running, also after a restart".into(),
                false,
            ),
            Self::Publish => (
                "give programs on this machine an address on the internet".into(),
                true,
            ),
            Self::Open => (
                "open ports on your router, so that the internet reaches its programs".into(),
                true,
            ),
        }
    }

    pub fn allows_run(&self, program: &str, args: &[String]) -> bool {
        let Self::Run(w) = self else { return false };
        w[0] == "*"
            || w[0] == program
                && args.len() >= w.len() - 1
                && w[1..].iter().zip(args).all(|(a, b)| a == b)
    }

    pub fn allows_net(&self, u: &Url) -> bool {
        let Self::Net(p) = self else { return false };
        if p == "*" {
            return true;
        }
        // a port in the permission is after the last colon, unless that belongs to [an IPv6 one]
        let (host, port) = match p.rsplit_once(':') {
            Some((h, n)) if !n.ends_with(']') => (h, n.parse().ok()),
            _ => (p.as_str(), None),
        };
        let usual = if u.tls { 443 } else { 80 };
        u.port == port.unwrap_or(usual)
            && match host.strip_prefix("*.") {
                Some(d) => u.host == d || u.host.ends_with(&format!(".{d}")),
                None => u.host == host,
            }
    }
}

/// The part of a web address that decides where it goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Url {
    pub tls: bool,
    pub host: String,
    pub port: u16,
}

impl FromStr for Url {
    type Err = anyhow::Error;
    /// Strict: whatever two programs might read differently is refused.
    fn from_str(s: &str) -> Result<Self> {
        if !s.bytes().all(|b| b.is_ascii_graphic()) || s.contains('\\') {
            bail!("the address contains characters that have to be percent-encoded");
        }
        let (tls, rest) = if let Some(r) = s.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = s.strip_prefix("http://") {
            (false, r)
        } else {
            bail!("only http:// and https:// addresses");
        };
        let place = rest.split(['/', '?', '#']).next().unwrap_or("");
        let (host, port) = match place.rsplit_once(':') {
            Some((h, p)) if !p.ends_with(']') => {
                let n = p.parse().ok().filter(|n| *n != 0);
                (
                    h,
                    n.ok_or_else(|| anyhow::anyhow!("bad port in the address"))?,
                )
            }
            _ => (place, if tls { 443 } else { 80 }),
        };
        let v6 = host.starts_with('[') && host.ends_with(']');
        let fine = if v6 {
            host[1..host.len() - 1]
                .parse::<std::net::Ipv6Addr>()
                .is_ok()
        } else {
            !host.is_empty()
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        };
        if !fine {
            bail!("bad host in the address");
        }
        Ok(Self {
            tls,
            host: host.to_ascii_lowercase(),
            port,
        })
    }
}
