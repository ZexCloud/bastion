//! HTTP(S) reverse proxy management on top of rust-rpxy.
//! We never reimplement the proxy: we generate rpxy's own config and rpxy
//! hot-reloads it.

use crate::paths::Home;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LoadBalance {
    #[default]
    None,
    RoundRobin,
    Random,
    Sticky,
    PrimaryBackup,
}

impl LoadBalance {
    pub const ALL: [LoadBalance; 5] = [
        Self::None,
        Self::RoundRobin,
        Self::Random,
        Self::Sticky,
        Self::PrimaryBackup,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::RoundRobin => "round_robin",
            Self::Random => "random",
            Self::Sticky => "sticky",
            Self::PrimaryBackup => "primary_backup",
        }
    }
    pub fn next(self) -> Self {
        let i = Self::ALL.iter().position(|x| *x == self).unwrap_or(0);
        Self::ALL[(i + 1) % Self::ALL.len()]
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum Tls {
    /// Plain HTTP only.
    #[default]
    Off,
    /// Let's Encrypt (ACME tls-alpn-01) handled by rpxy.
    Acme,
    /// Your own certificate files.
    Files { cert: String, key: String },
    /// A certificate Bastion obtains and renews itself (DNS-01, wildcards): its name in `[[certs]]`.
    Managed { cert: String },
}

impl Tls {
    pub fn label(&self) -> &'static str {
        match self {
            Tls::Off => "http",
            Tls::Acme => "https · acme",
            Tls::Files { .. } => "https · cert",
            Tls::Managed { .. } => "https · managed",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Upstream {
    /// `host:port` or `host`
    pub location: String,
    #[serde(default)]
    pub tls: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct App {
    pub name: String,
    pub server_name: String,
    pub upstreams: Vec<Upstream>,
    #[serde(default)]
    pub load_balance: LoadBalance,
    #[serde(default)]
    pub tls: Tls,
    #[serde(default = "yes")]
    pub https_redirection: bool,
    /// label that ties things together, see `groups`
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub group: String,
}

fn yes() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProxyConfig {
    pub listen_port: u16,
    pub listen_port_tls: u16,
    #[serde(default)]
    pub acme_email: String,
    /// Let a browser use one connection for several sites. Browsers do that by themselves when a
    /// certificate covers both names; refused, some show an error (421) instead of trying again.
    #[serde(default = "yes")]
    pub shared_connections: bool,
    #[serde(default)]
    pub apps: Vec<App>,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            listen_port: 80,
            listen_port_tls: 443,
            acme_email: String::new(),
            shared_connections: true,
            apps: vec![],
        }
    }
}

/// Quote a string as a TOML basic string.
pub fn q(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// Table keys must be bare-safe.
fn key(name: &str) -> String {
    let k: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if k.is_empty() { "app".into() } else { k }
}

impl ProxyConfig {
    pub fn validate(&self) -> Vec<String> {
        let mut e = vec![];
        let mut seen = std::collections::HashSet::new();
        for a in &self.apps {
            if a.server_name.trim().is_empty() {
                e.push(format!("{}: server name is empty", a.name));
            }
            if a.upstreams.is_empty() {
                e.push(format!("{}: needs at least one upstream", a.name));
            }
            if !seen.insert(key(&a.name)) {
                e.push(format!("{}: duplicate app name", a.name));
            }
            if a.tls == Tls::Acme && self.acme_email.trim().is_empty() {
                e.push(format!("{}: ACME needs an email (proxy settings)", a.name));
            }
        }
        e
    }

    /// Render rpxy's config.toml.
    pub fn render(&self, home: &Home) -> String {
        self.render_for(home, None)
    }

    /// `behind_l4` = the port rpxy really listens on for HTTPS when rpxy-l4 holds the public one.
    pub fn render_for(&self, home: &Home, behind_l4: Option<u16>) -> String {
        let mut o = String::from("# Generated by Bastion. Edit in the dashboard, not here.\n");
        let any_tls = self.apps.iter().any(|a| a.tls != Tls::Off);
        let _ = writeln!(o, "listen_port = {}", self.listen_port);
        if any_tls {
            let _ = writeln!(
                o,
                "listen_port_tls = {}",
                behind_l4.unwrap_or(self.listen_port_tls)
            );
            if behind_l4.is_some() {
                // redirects and HTTP/3 hints must point at the public port, not the internal one
                let _ = writeln!(o, "public_https_port = {}", self.listen_port_tls);
            }
        }
        let _ = writeln!(o, "listen_ipv6 = true");
        let _ = writeln!(o, "redact_query_in_access_log = true");
        if let Some(a) = self.apps.first() {
            let _ = writeln!(o, "default_app = {}", q(&key(&a.name)));
        }
        o.push_str("\n[apps]\n");
        for a in &self.apps {
            let k = key(&a.name);
            let _ = writeln!(o, "\n[apps.{k}]\nserver_name = {}", q(&a.server_name));
            match &a.tls {
                Tls::Off => {}
                Tls::Acme => {
                    let _ = writeln!(
                        o,
                        "tls = {{ https_redirection = {}, acme = true }}",
                        a.https_redirection
                    );
                }
                Tls::Managed { cert } => {
                    let d = home.acme_dir().join("certs").join(cert);
                    let _ = writeln!(
                        o,
                        "tls = {{ https_redirection = {}, tls_cert_path = {}, tls_cert_key_path = {} }}",
                        a.https_redirection,
                        q(&d.join("fullchain.pem").to_string_lossy()),
                        q(&d.join("privkey.pem").to_string_lossy())
                    );
                }
                Tls::Files { cert, key } => {
                    let _ = writeln!(
                        o,
                        "tls = {{ https_redirection = {}, tls_cert_path = {}, tls_cert_key_path = {} }}",
                        a.https_redirection,
                        q(cert),
                        q(key)
                    );
                }
            }
            let ups: Vec<String> = a
                .upstreams
                .iter()
                .map(|u| format!("{{ location = {}, tls = {} }}", q(&u.location), u.tls))
                .collect();
            let _ = writeln!(
                o,
                "\n[[apps.{k}.reverse_proxy]]\nupstream = [{}]\nload_balance = {}",
                ups.join(", "),
                q(a.load_balance.as_str())
            );
        }
        // before [experimental.acme]; only sites with HTTPS can share a connection
        if self.shared_connections && self.apps.iter().filter(|a| a.tls != Tls::Off).count() > 1 {
            o.push_str("\n[experimental]\nignore_sni_consistency = true\n");
        }
        if self.apps.iter().any(|a| a.tls == Tls::Acme) {
            let _ = writeln!(
                o,
                "\n[experimental.acme]\nemail = {}\nregistry_path = {}",
                q(&self.acme_email),
                q(&home.acme_dir().to_string_lossy())
            );
        }
        o
    }
}
