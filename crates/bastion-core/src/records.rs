//! Editing a DNS provider's zones and records from Bastion (currently dynv6's REST API v2).
//!
//! The same HTTP token that does dynamic DNS does this too. A token limited to one zone only sees
//! that zone; creating zones needs an unrestricted token.

use crate::{
    dnsprov::Provider,
    http::{self, Resp},
};
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

/// Record types the dynv6 API accepts.
pub const TYPES: [&str; 8] = ["A", "AAAA", "CAA", "CNAME", "MX", "SPF", "SRV", "TXT"];

/// API address; `BASTION_DYNV6_API` points it at a test server.
pub fn base() -> String {
    std::env::var("BASTION_DYNV6_API").unwrap_or_else(|_| "https://dynv6.com/api/v2".into())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Zone {
    pub id: u64,
    pub name: String,
    pub ipv4: String,
    pub ipv6_prefix: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rec {
    pub id: u64,
    pub typ: String,
    /// relative to the zone; empty = the zone itself
    pub name: String,
    pub data: String,
    pub priority: Option<u32>,
    pub weight: Option<u32>,
    pub port: Option<u32>,
    pub flags: Option<u32>,
    pub tag: String,
    /// what the provider expands `data` to (full names, EUI-64 addresses)
    pub expanded: String,
}

/// Does this account's provider have a records API Bastion can drive?
pub fn supported(p: &Provider) -> bool {
    matches!(p, Provider::Dynv6 { .. })
}

fn token(p: &Provider) -> Result<&str> {
    match p {
        Provider::Dynv6 { token } => Ok(token),
        _ => bail!("the records editor works with dynv6 accounts for now"),
    }
}

fn call(tok: &str, method: &str, path: &str, body: Option<&Value>) -> Result<Resp> {
    let auth = format!("Bearer {tok}");
    let h = [
        ("Authorization", auth.as_str()),
        ("Accept", "application/json"),
        ("Content-Type", "application/json"),
    ];
    let b = body.map(|v| v.to_string());
    let r = http::request(method, &format!("{}{path}", base()), &h, b.as_deref(), &[])?;
    if r.ok() {
        return Ok(r);
    }
    let why = match r.status {
        401 => "the token is not valid (create an HTTP token on dynv6.com/keys)".to_string(),
        403 => {
            "this token may not do that (a token limited to one zone cannot list or create zones)"
                .to_string()
        }
        404 => "not found".to_string(),
        s => format!("HTTP {s}: {}", r.body.trim()),
    };
    bail!("dynv6: {why}")
}

fn s(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or("").to_string()
}

fn n(v: &Value, k: &str) -> Option<u32> {
    v[k].as_u64().map(|x| x as u32)
}

pub fn zones(p: &Provider) -> Result<Vec<Zone>> {
    let r = call(token(p)?, "GET", "/zones", None)?;
    let v: Value = serde_json::from_str(&r.body).context("dynv6 sent something unexpected")?;
    let mut z: Vec<Zone> = v
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|z| {
            Some(Zone {
                id: z["id"].as_u64()?,
                name: s(z, "name"),
                ipv4: s(z, "ipv4address"),
                ipv6_prefix: s(z, "ipv6prefix"),
            })
        })
        .collect();
    z.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(z)
}

pub fn parse_rec(v: &Value) -> Option<Rec> {
    Some(Rec {
        id: v["id"].as_u64()?,
        typ: s(v, "type"),
        name: s(v, "name"),
        data: s(v, "data"),
        priority: n(v, "priority"),
        weight: n(v, "weight"),
        port: n(v, "port"),
        flags: n(v, "flags"),
        tag: s(v, "tag"),
        expanded: s(v, "expandedData"),
    })
}

pub fn records(p: &Provider, zone: u64) -> Result<Vec<Rec>> {
    let r = call(token(p)?, "GET", &format!("/zones/{zone}/records"), None)?;
    let v: Value = serde_json::from_str(&r.body).context("dynv6 sent something unexpected")?;
    let mut out: Vec<Rec> = v
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(parse_rec)
        .collect();
    out.sort_by(|a, b| (&a.typ, &a.name, a.id).cmp(&(&b.typ, &b.name, b.id)));
    Ok(out)
}

/// The names out of `names` (full ones, `*.zone` too) that have no address in `zone` yet, as
/// CNAMEs to the zone. What exists is never touched.
pub fn missing_names(zone: &str, have: &[Rec], names: &[String]) -> Vec<Rec> {
    let mut out: Vec<Rec> = vec![];
    for n in names {
        let Some(rel) = n.strip_suffix(&format!(".{zone}")) else {
            continue;
        };
        let taken = |r: &Rec| {
            r.name.eq_ignore_ascii_case(rel) && matches!(r.typ.as_str(), "A" | "AAAA" | "CNAME")
        };
        if !have.iter().chain(&out).any(taken) {
            out.push(Rec {
                typ: "CNAME".into(),
                name: rel.to_string(),
                data: format!("{zone}."),
                ..Default::default()
            });
        }
    }
    out
}

/// Make sure `names` lead to the dynv6 zone `zone`. Returns the full names that had to be added.
pub fn ensure_names(p: &Provider, zone: &str, names: &[String]) -> Result<Vec<String>> {
    let z = zones(p)?
        .into_iter()
        .find(|z| z.name.eq_ignore_ascii_case(zone))
        .with_context(|| format!("this account has no zone {zone}"))?;
    let mut added = vec![];
    for r in missing_names(&z.name, &records(p, z.id)?, names) {
        add(p, z.id, &r)?;
        added.push(format!("{}.{}", r.name, z.name));
    }
    Ok(added)
}

impl Rec {
    /// Catch mistakes before they reach the provider.
    pub fn validate(&self) -> Result<()> {
        if !TYPES.contains(&self.typ.as_str()) {
            bail!("type must be one of {}", TYPES.join(", "));
        }
        if self.data.trim().is_empty() {
            bail!("the value is empty");
        }
        if self.name.contains(char::is_whitespace) || self.name.contains('/') {
            bail!(
                "the name cannot contain spaces or slashes (use @ or leave it empty for the zone itself)"
            );
        }
        match self.typ.as_str() {
            "A" => {
                self.data
                    .trim()
                    .parse::<std::net::Ipv4Addr>()
                    .map_err(|_| anyhow::anyhow!("an A record needs an IPv4 address"))?;
            }
            "AAAA" => {
                self.data
                    .trim()
                    .parse::<std::net::Ipv6Addr>()
                    .map_err(|_| anyhow::anyhow!("an AAAA record needs an IPv6 address"))?;
            }
            "MX" if self.priority.is_none() => {
                bail!("MX needs a priority (lower is preferred, e.g. 10)")
            }
            "SRV" if self.priority.is_none() || self.weight.is_none() || self.port.is_none() => {
                bail!("SRV needs priority, weight and port")
            }
            "CAA" if self.tag.trim().is_empty() => {
                bail!("CAA needs a tag: issue, issuewild or iodef")
            }
            "CAA" if !["issue", "issuewild", "iodef"].contains(&self.tag.trim()) => {
                bail!("CAA tag must be issue, issuewild or iodef")
            }
            _ => {}
        }
        Ok(())
    }

    /// The fields this type actually uses.
    fn body(&self, with_type: bool) -> Value {
        let mut b = json!({"name": self.name, "data": self.data.trim()});
        if with_type {
            b["type"] = json!(self.typ);
        }
        let mut put = |k: &str, v: Option<u32>| {
            if let Some(v) = v {
                b[k] = json!(v);
            }
        };
        match self.typ.as_str() {
            "MX" => put("priority", self.priority),
            "SRV" => {
                put("priority", self.priority);
                put("weight", self.weight);
                put("port", self.port);
            }
            "CAA" => put("flags", Some(self.flags.unwrap_or(0))),
            _ => {}
        }
        if self.typ == "CAA" {
            b["tag"] = json!(self.tag.trim());
        }
        b
    }
}

pub fn add(p: &Provider, zone: u64, r: &Rec) -> Result<Rec> {
    r.validate()?;
    let resp = call(
        token(p)?,
        "POST",
        &format!("/zones/{zone}/records"),
        Some(&r.body(true)),
    )?;
    let v: Value = serde_json::from_str(&resp.body).unwrap_or(Value::Null);
    Ok(parse_rec(&v).unwrap_or_else(|| r.clone()))
}

pub fn update(p: &Provider, zone: u64, r: &Rec) -> Result<()> {
    r.validate()?;
    call(
        token(p)?,
        "PATCH",
        &format!("/zones/{zone}/records/{}", r.id),
        Some(&r.body(false)),
    )?;
    Ok(())
}

pub fn delete(p: &Provider, zone: u64, id: u64) -> Result<()> {
    call(
        token(p)?,
        "DELETE",
        &format!("/zones/{zone}/records/{id}"),
        None,
    )?;
    Ok(())
}

pub fn add_zone(p: &Provider, name: &str) -> Result<Zone> {
    let name = name.trim().trim_end_matches('.').to_lowercase();
    if name.is_empty() || name.contains(char::is_whitespace) || !name.contains('.') {
        bail!("a zone name looks like myhost.dynv6.net");
    }
    let r = call(token(p)?, "POST", "/zones", Some(&json!({"name": name})))?;
    let v: Value = serde_json::from_str(&r.body).context("dynv6 sent something unexpected")?;
    Ok(Zone {
        id: v["id"]
            .as_u64()
            .context("dynv6 did not say the new zone's id")?,
        name: s(&v, "name"),
        ipv4: s(&v, "ipv4address"),
        ipv6_prefix: s(&v, "ipv6prefix"),
    })
}

pub fn delete_zone(p: &Provider, id: u64) -> Result<()> {
    call(token(p)?, "DELETE", &format!("/zones/{id}"), None)?;
    Ok(())
}

/// An IPv6 address a name still answers with, and how to take it away.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stray {
    pub data: String,
    kind: Kind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Kind {
    /// a dynv6 zone's own prefix
    Prefix(String),
    /// a dynv6 record (zone, record)
    Record(u64, u64),
    /// a Cloudflare record (zone, record)
    Cloudflare(String, String),
}

/// What makes the bare name `host` answer over IPv6. Empty for providers that cannot be asked.
pub fn published_v6(p: &Provider, host: &str) -> Result<Vec<Stray>> {
    let stray = |data: String, kind| Stray { data, kind };
    if let Provider::Cloudflare { token } = p {
        return Ok(crate::dnsprov::cf_aaaa(token, host)?
            .into_iter()
            .map(|(z, id, ip)| stray(ip, Kind::Cloudflare(z, id)))
            .collect());
    }
    if !supported(p) {
        return Ok(vec![]);
    }
    let Some(z) = zones(p)?
        .into_iter()
        .find(|z| z.name.eq_ignore_ascii_case(host))
    else {
        return Ok(vec![]);
    };
    let mut out = vec![];
    if !z.ipv6_prefix.is_empty() {
        out.push(stray(z.ipv6_prefix, Kind::Prefix(z.name)));
    }
    for r in records(p, z.id)? {
        if r.typ == "AAAA" && matches!(r.name.as_str(), "" | "@") {
            out.push(stray(r.data, Kind::Record(z.id, r.id)));
        }
    }
    Ok(out)
}

pub fn remove_stray(p: &Provider, s: &Stray) -> Result<()> {
    match (&s.kind, p) {
        (Kind::Record(zone, id), _) => delete(p, *zone, *id),
        // the API ignores an emptied prefix; only the update address takes it away
        (Kind::Prefix(zone), _) => crate::dnsprov::dynv6_clear_prefix(token(p)?, zone),
        (Kind::Cloudflare(zone, id), Provider::Cloudflare { token }) => {
            crate::dnsprov::cf_delete(token, zone, id)
        }
        _ => bail!("that record belongs to another account"),
    }
}
