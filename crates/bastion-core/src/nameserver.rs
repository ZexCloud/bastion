//! Authoritative DNS server on top of hickory-dns (pure Rust).
//! Bastion owns the zones; we generate BIND-format zone files plus hickory's
//! named.toml. hickory has no hot reload, so changes restart it (sub-second).

use crate::proxy::q;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RType {
    A,
    Aaaa,
    Cname,
    Mx,
    Txt,
    Ns,
    Srv,
    Caa,
}

impl RType {
    pub const ALL: [RType; 8] = [
        Self::A,
        Self::Aaaa,
        Self::Cname,
        Self::Mx,
        Self::Txt,
        Self::Ns,
        Self::Srv,
        Self::Caa,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
            Self::Cname => "CNAME",
            Self::Mx => "MX",
            Self::Txt => "TXT",
            Self::Ns => "NS",
            Self::Srv => "SRV",
            Self::Caa => "CAA",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|t| t.as_str().eq_ignore_ascii_case(s.trim()))
    }
    pub fn hint(self) -> &'static str {
        match self {
            Self::A => "IPv4 address: 203.0.113.7",
            Self::Aaaa => "IPv6 address: 2001:db8::7",
            Self::Cname => "target host: other.example.org",
            Self::Mx => "priority host: 10 mail.example.org",
            Self::Txt => "text: v=spf1 mx -all",
            Self::Ns => "name server host: ns2.example.org",
            Self::Srv => "priority weight port host: 0 5 5060 sip.example.org",
            Self::Caa => "flags tag value: 0 issue letsencrypt.org",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Rec {
    /// `@` for the zone itself, a relative label like `www`, or a name ending in `.`
    pub name: String,
    pub rtype: RType,
    pub value: String,
    /// 0 = the zone default
    #[serde(default)]
    pub ttl: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Zone {
    pub name: String,
    /// Primary name server (the SOA MNAME and the zone's NS record).
    pub primary_ns: String,
    /// Hostmaster mailbox, `you@example.org`.
    pub admin: String,
    #[serde(default)]
    pub serial: u32,
    pub ttl: u32,
    #[serde(default)]
    pub records: Vec<Rec>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NsConfig {
    pub listen_port: u16,
    #[serde(default)]
    pub zones: Vec<Zone>,
    /// answers for the devices at home, too
    #[serde(default)]
    pub home: crate::homedns::HomeDns,
}

impl Default for NsConfig {
    fn default() -> Self {
        Self {
            listen_port: 53,
            zones: vec![],
            home: Default::default(),
        }
    }
}

/// Make a hostname absolute. `mail` -> `mail.<zone>.`, `a.b` -> `a.b.`, `a.b.` stays.
fn absolute(host: &str, zone: &str) -> String {
    let h = host.trim();
    if h == "@" {
        format!("{zone}.")
    } else if h.ends_with('.') {
        h.to_string()
    } else if h.contains('.') {
        format!("{h}.")
    } else {
        format!("{h}.{zone}.")
    }
}

fn valid_label_name(n: &str) -> bool {
    n == "@"
        || (!n.is_empty()
            && n.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '*')))
}

impl Rec {
    pub fn validate(&self) -> Result<()> {
        if !valid_label_name(self.name.trim()) {
            bail!(
                "name '{}' may only use letters, digits, - _ . * or @",
                self.name
            );
        }
        let parts: Vec<&str> = self.value.split_whitespace().collect();
        match self.rtype {
            RType::A => {
                self.value
                    .trim()
                    .parse::<Ipv4Addr>()
                    .context("A needs an IPv4 address")?;
            }
            RType::Aaaa => {
                self.value
                    .trim()
                    .parse::<Ipv6Addr>()
                    .context("AAAA needs an IPv6 address")?;
            }
            RType::Cname | RType::Ns => {
                if parts.len() != 1 {
                    bail!("{} needs exactly one host name", self.rtype.as_str())
                }
            }
            RType::Mx => {
                if parts.len() != 2 || parts[0].parse::<u16>().is_err() {
                    bail!("MX looks like: 10 mail.example.org")
                }
            }
            RType::Srv => {
                if parts.len() != 4 || parts[..3].iter().any(|p| p.parse::<u16>().is_err()) {
                    bail!("SRV looks like: 0 5 5060 host.example.org")
                }
            }
            RType::Caa => {
                if parts.len() < 3 || parts[0].parse::<u8>().is_err() {
                    bail!("CAA looks like: 0 issue letsencrypt.org")
                }
            }
            RType::Txt => {
                if self.value.trim().is_empty() {
                    bail!("TXT needs some text")
                }
            }
        }
        if self.rtype == RType::Cname && self.name.trim() == "@" {
            bail!("a CNAME cannot sit at the zone apex (@)");
        }
        Ok(())
    }

    fn render(&self, zone: &str, default_ttl: u32) -> String {
        let ttl = if self.ttl == 0 { default_ttl } else { self.ttl };
        let p: Vec<&str> = self.value.split_whitespace().collect();
        let data = match self.rtype {
            RType::A | RType::Aaaa => self.value.trim().to_string(),
            RType::Cname | RType::Ns => absolute(p[0], zone),
            RType::Mx => format!("{} {}", p[0], absolute(p[1], zone)),
            RType::Srv => format!("{} {} {} {}", p[0], p[1], p[2], absolute(p[3], zone)),
            RType::Caa => format!(
                "{} {} {}",
                p[0],
                p[1],
                q(p[2..].join(" ").trim_matches('"'))
            ),
            // TXT strings are limited to 255 bytes each: split longer text into chunks.
            RType::Txt => {
                let t = self.value.trim().trim_matches('"');
                let chunks: Vec<String> = t
                    .as_bytes()
                    .chunks(255)
                    .map(|c| q(&String::from_utf8_lossy(c)))
                    .collect();
                chunks.join(" ")
            }
        };
        format!(
            "{} {ttl} IN {} {data}\n",
            self.name.trim(),
            self.rtype.as_str()
        )
    }
}

fn today() -> u32 {
    // civil date from the unix day number (Howard Hinnant's algorithm)
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64;
    let z = secs / 86400 + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y * 10000 + m * 100 + d) as u32
}

impl Zone {
    pub fn new(name: &str, primary_ns: &str, admin: &str) -> Self {
        let name = name.trim().trim_end_matches('.').to_lowercase();
        let primary_ns = if primary_ns.trim().is_empty() {
            format!("ns1.{name}")
        } else {
            primary_ns.trim().trim_end_matches('.').to_string()
        };
        let admin = if admin.trim().is_empty() {
            format!("hostmaster@{name}")
        } else {
            admin.trim().to_string()
        };
        Zone {
            name,
            primary_ns,
            admin,
            serial: 0,
            ttl: 3600,
            records: vec![],
        }
    }

    /// Every change must raise the serial or secondaries will not notice it.
    pub fn bump_serial(&mut self) {
        self.serial = (self.serial + 1).max(today() * 100);
    }

    pub fn validate(&self) -> Result<()> {
        if self.name.is_empty() || !self.name.contains('.') && self.name != "localhost" {
            bail!("zone '{}' should be a domain like example.org", self.name);
        }
        if !self
            .name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
        {
            bail!("zone name may only use letters, digits, - and .");
        }
        if !self.admin.contains('@') {
            bail!("admin must be an email address");
        }
        for r in &self.records {
            r.validate()
                .with_context(|| format!("record {} {}", r.name, r.rtype.as_str()))?;
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        let mbox = absolute(&self.admin.replacen('@', ".", 1), &self.name);
        let mut o = format!("$ORIGIN {}.\n$TTL {}\n", self.name, self.ttl);
        let _ = writeln!(
            o,
            "@ IN SOA {} {mbox} ( {} 7200 900 1209600 {} )",
            absolute(&self.primary_ns, &self.name),
            self.serial.max(1),
            self.ttl.min(3600)
        );
        let _ = writeln!(o, "@ IN NS {}", absolute(&self.primary_ns, &self.name));
        for r in &self.records {
            o.push_str(&r.render(&self.name, self.ttl));
        }
        o
    }

    pub fn file_name(&self) -> String {
        format!("{}.zone", self.name)
    }
}

impl NsConfig {
    pub fn validate(&self) -> Vec<String> {
        let mut e = vec![];
        let mut seen = std::collections::HashSet::new();
        for z in &self.zones {
            if !seen.insert(z.name.clone()) {
                e.push(format!("{}: duplicate zone", z.name));
            }
            if let Err(x) = z.validate() {
                e.push(format!("{}: {x:#}", z.name));
            }
        }
        e
    }

    /// hickory's named.toml; zone files live in `zone_dir`.
    pub fn render(&self, zone_dir: &std::path::Path) -> String {
        let mut o = String::from("# Generated by Bastion. Edit in the dashboard, not here.\n");
        let (v4, v6) = crate::homedns::listen(self.listen_port);
        let l = |v: &[String]| v.iter().map(|a| q(a)).collect::<Vec<_>>().join(", ");
        let _ = writeln!(
            o,
            "listen_port = {}\nlisten_addrs_ipv4 = [{}]\nlisten_addrs_ipv6 = [{}]",
            self.listen_port,
            l(&v4),
            l(&v6)
        );
        let _ = writeln!(o, "directory = {}", q(&zone_dir.to_string_lossy()));
        if self.home.on {
            let own: Vec<String> = self.zones.iter().map(|z| z.name.clone()).collect();
            o.push_str(&self.home.render(&own, &crate::homedns::networks()));
        }
        for z in &self.zones {
            let _ = writeln!(
                o,
                "\n[[zones]]\nzone = {}\nzone_type = \"Primary\"\nfile = {}\naxfr_policy = \"Deny\"",
                q(&z.name),
                q(&z.file_name())
            );
        }
        o
    }
}
