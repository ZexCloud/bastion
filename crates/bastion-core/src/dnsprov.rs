//! DNS providers, defined once and used twice: to keep a hostname pointed at this machine
//! (dynamic DNS) and to publish `_acme-challenge` TXT records (DNS-01 certificates).
//!
//! Built in: dynv6, DuckDNS, Cloudflare. Anything else is added by hand as a URL template
//! or as a command (your own script, called with `BASTION_*` environment variables).

use crate::http::{self, enc};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Account {
    pub name: String,
    #[serde(flatten)]
    pub kind: Provider,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub enum Provider {
    /// https://dynv6.com, token from https://dynv6.com/keys
    Dynv6 { token: String },
    /// https://www.duckdns.org
    Duckdns { token: String },
    /// API token with "Zone: DNS: Edit"
    Cloudflare { token: String },
    /// Your own HTTP GET. Placeholders: {host} {ipv4} {ipv6} {prefix}
    Url { url: String },
    /// Your own script (run with `sh -c`). See `BASTION_*` variables in the README.
    Command { command: String },
}

pub const KINDS: [&str; 5] = ["dynv6", "duckdns", "cloudflare", "url", "command"];

/// What to publish for a hostname. `None` leaves that part untouched.
#[derive(Clone, Debug, Default)]
pub struct Update {
    pub host: String,
    /// `Some("auto")` lets providers that can (dynv6, DuckDNS) read the address from the request.
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    /// IPv6 network in CIDR notation, e.g. `2a02:1234:5678:9a00::/64`
    pub ipv6_prefix: Option<String>,
}

impl Provider {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Dynv6 { .. } => "dynv6",
            Self::Duckdns { .. } => "duckdns",
            Self::Cloudflare { .. } => "cloudflare",
            Self::Url { .. } => "url",
            Self::Command { .. } => "command",
        }
    }

    pub fn from_kind(kind: &str, secret: &str) -> Option<Self> {
        let s = secret.to_string();
        Some(match kind {
            "dynv6" => Self::Dynv6 { token: s },
            "duckdns" => Self::Duckdns { token: s },
            "cloudflare" => Self::Cloudflare { token: s },
            "url" => Self::Url { url: s },
            "command" => Self::Command { command: s },
            _ => return None,
        })
    }

    /// The token / URL / command, for editing.
    pub fn secret(&self) -> &str {
        match self {
            Self::Dynv6 { token } | Self::Duckdns { token } | Self::Cloudflare { token } => token,
            Self::Url { url } => url,
            Self::Command { command } => command,
        }
    }

    /// Can the provider read our IPv4 address from the request itself?
    pub fn detects_ipv4(&self) -> bool {
        matches!(self, Self::Dynv6 { .. } | Self::Duckdns { .. })
    }

    pub fn can_set_prefix(&self) -> bool {
        matches!(
            self,
            Self::Dynv6 { .. } | Self::Command { .. } | Self::Url { .. }
        )
    }

    pub fn can_txt(&self) -> bool {
        !matches!(self, Self::Url { .. })
    }

    /// Publish the addresses. Returns the provider's own answer.
    pub fn update(&self, u: &Update) -> Result<String> {
        match self {
            Self::Dynv6 { token } => dynv6_update(token, u),
            Self::Duckdns { token } => duck_update(token, u),
            Self::Cloudflare { token } => cf_update(token, u),
            Self::Url { url } => {
                let url = url
                    .replace("{host}", &enc(&u.host))
                    .replace("{ipv4}", &enc(u.ipv4.as_deref().unwrap_or("")))
                    .replace("{ipv6}", &enc(u.ipv6.as_deref().unwrap_or("")))
                    .replace("{prefix}", &enc(u.ipv6_prefix.as_deref().unwrap_or("")));
                let r = http::get(&url, &[], &[])?;
                if !r.ok() {
                    bail!("HTTP {}: {}", r.status, r.body.trim());
                }
                Ok(r.body.trim().to_string())
            }
            Self::Command { command } => run_command(
                command,
                &[
                    ("BASTION_ACTION", "update"),
                    ("BASTION_HOST", &u.host),
                    ("BASTION_IPV4", u.ipv4.as_deref().unwrap_or("")),
                    ("BASTION_IPV6", u.ipv6.as_deref().unwrap_or("")),
                    (
                        "BASTION_IPV6_PREFIX",
                        u.ipv6_prefix.as_deref().unwrap_or(""),
                    ),
                ],
            ),
        }
    }

    /// Add a TXT record `name` (a full name such as `_acme-challenge.example.org`).
    pub fn set_txt(&self, name: &str, value: &str) -> Result<()> {
        match self {
            Self::Dynv6 { token } => dynv6_txt(token, name, Some(value)),
            Self::Duckdns { token } => duck_txt(token, name, Some(value)),
            Self::Cloudflare { token } => cf_txt(token, name, Some(value)),
            Self::Command { command } => run_command(
                command,
                &[
                    ("BASTION_ACTION", "txt-set"),
                    ("BASTION_TXT_NAME", name),
                    ("BASTION_TXT_VALUE", value),
                ],
            )
            .map(|_| ()),
            Self::Url { .. } => bail!("a URL account can only update addresses, not TXT records"),
        }
    }

    pub fn clear_txt(&self, name: &str, value: &str) -> Result<()> {
        match self {
            Self::Dynv6 { token } => dynv6_txt(token, name, None),
            Self::Duckdns { token } => duck_txt(token, name, None),
            Self::Cloudflare { token } => cf_txt(token, name, None),
            Self::Command { command } => run_command(
                command,
                &[
                    ("BASTION_ACTION", "txt-clear"),
                    ("BASTION_TXT_NAME", name),
                    ("BASTION_TXT_VALUE", value),
                ],
            )
            .map(|_| ()),
            Self::Url { .. } => Ok(()),
        }
    }
}

fn run_command(cmd: &str, env: &[(&str, &str)]) -> Result<String> {
    let out = std::process::Command::new("sh")
        .arg("-c")
        .arg(cmd)
        .envs(env.iter().copied())
        .stdin(std::process::Stdio::null())
        .output()
        .context("running the command")?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if !out.status.success() {
        bail!("command failed ({}): {}", out.status, text.trim());
    }
    Ok(text.trim().to_string())
}

fn json(r: &http::Resp) -> Result<serde_json::Value> {
    serde_json::from_str(&r.body).with_context(|| format!("unexpected answer (HTTP {})", r.status))
}

// ---------------------------------------------------------------- dynv6

fn dynv6_update(token: &str, u: &Update) -> Result<String> {
    let mut answers = vec![];
    // a test server answers both
    let test = std::env::var("BASTION_DYNV6_API")
        .ok()
        .map(|b| b.trim_end_matches("/api/v2").to_string());
    // "auto" must travel over the matching IP version, hence the ipv4. host name
    if let Some(v4) = &u.ipv4 {
        let base = test.as_deref().unwrap_or(if v4 == "auto" {
            "https://ipv4.dynv6.com"
        } else {
            "https://dynv6.com"
        });
        let url = format!(
            "{base}/api/update?zone={}&token={}&ipv4={}",
            enc(&u.host),
            enc(token),
            enc(v4)
        );
        answers.push(dynv6_get(&url, &["-4"])?);
    }
    if u.ipv6.is_some() || u.ipv6_prefix.is_some() {
        let mut url = format!(
            "{}/api/update?zone={}&token={}",
            test.as_deref().unwrap_or("https://dynv6.com"),
            enc(&u.host),
            enc(token)
        );
        if let Some(a) = &u.ipv6 {
            url.push_str(&format!("&ipv6={}", enc(a)));
        }
        if let Some(p) = &u.ipv6_prefix {
            url.push_str(&format!("&ipv6prefix={}", enc(p)));
        }
        answers.push(dynv6_get(&url, &[])?);
    }
    Ok(answers.join("; "))
}

impl Provider {
    /// DuckDNS keeps an address until everything is cleared; the update that follows sets the rest.
    pub(crate) fn forget_duck(&self, host: &str) -> Result<()> {
        if let Self::Duckdns { token } = self {
            duck_call(&format!(
                "https://www.duckdns.org/update?domains={}&token={}&clear=true",
                enc(&duck_domain(host)),
                enc(token)
            ))?;
        }
        Ok(())
    }
}

/// The AAAA records of `host`, as (zone id, record id, address).
pub(crate) fn cf_aaaa(token: &str, host: &str) -> Result<Vec<(String, String, String)>> {
    let zone = cf_zone(token, host)?;
    let v = cf_call(
        token,
        "GET",
        &format!("/zones/{zone}/dns_records?type=AAAA&name={}", enc(host)),
        None,
    )?;
    Ok(v["result"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| {
            Some((
                zone.clone(),
                r["id"].as_str()?.to_string(),
                r["content"].as_str()?.to_string(),
            ))
        })
        .collect())
}

pub(crate) fn cf_delete(token: &str, zone: &str, id: &str) -> Result<()> {
    cf_call(
        token,
        "DELETE",
        &format!("/zones/{zone}/dns_records/{id}"),
        None,
    )
    .map(|_| ())
}

pub(crate) fn dynv6_clear_prefix(token: &str, zone: &str) -> Result<()> {
    let base = std::env::var("BASTION_DYNV6_API").map_or_else(
        |_| "https://dynv6.com".to_string(),
        |b| b.trim_end_matches("/api/v2").to_string(),
    );
    dynv6_get(
        &format!(
            "{base}/api/update?zone={}&token={}&ipv6prefix=-",
            enc(zone),
            enc(token)
        ),
        &[],
    )
    .map(|_| ())
}

fn dynv6_get(url: &str, extra: &[&str]) -> Result<String> {
    let r = http::get(url, &[], extra)?;
    if !r.ok() {
        bail!("dynv6 said HTTP {}: {}", r.status, r.body.trim());
    }
    Ok(r.body.trim().to_string())
}

fn dynv6_zone(token: &str, fqdn: &str) -> Result<(u64, String)> {
    let v6 = crate::records::base();
    let auth = format!("Bearer {token}");
    let h = [("Authorization", auth.as_str())];
    let r = http::get(&format!("{v6}/zones"), &h, &[])?;
    if !r.ok() {
        bail!("dynv6: HTTP {} listing zones", r.status);
    }
    let v = json(&r)?;
    let mut best: Option<(u64, String)> = None;
    for z in v.as_array().into_iter().flatten() {
        let (Some(id), Some(name)) = (z["id"].as_u64(), z["name"].as_str()) else {
            continue;
        };
        if (fqdn == name || fqdn.ends_with(&format!(".{name}")))
            && best.as_ref().is_none_or(|b| name.len() > b.1.len())
        {
            best = Some((id, name.to_string()));
        }
    }
    best.with_context(|| format!("no dynv6 zone of yours contains {fqdn}"))
}

fn dynv6_txt(token: &str, fqdn: &str, value: Option<&str>) -> Result<()> {
    let v6 = crate::records::base();
    let (id, zone) = dynv6_zone(token, fqdn)?;
    let auth = format!("Bearer {token}");
    let h = [
        ("Authorization", auth.as_str()),
        ("Content-Type", "application/json"),
    ];
    let rel = fqdn
        .strip_suffix(&format!(".{zone}"))
        .unwrap_or("")
        .to_string();
    match value {
        Some(v) => {
            let body = serde_json::json!({"type":"TXT","name":rel,"data":v}).to_string();
            let r = http::request(
                "POST",
                &format!("{v6}/zones/{id}/records"),
                &h,
                Some(&body),
                &[],
            )?;
            if !r.ok() {
                bail!(
                    "dynv6: HTTP {} adding the TXT record: {}",
                    r.status,
                    r.body.trim()
                );
            }
        }
        None => {
            let r = http::get(&format!("{v6}/zones/{id}/records"), &h, &[])?;
            for rec in json(&r)?.as_array().into_iter().flatten() {
                if rec["type"] == "TXT" && rec["name"].as_str() == Some(rel.as_str()) {
                    if let Some(rid) = rec["id"].as_u64() {
                        let _ = http::request(
                            "DELETE",
                            &format!("{v6}/zones/{id}/records/{rid}"),
                            &h,
                            None,
                            &[],
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

// -------------------------------------------------------------- duckdns

fn duck_domain(host: &str) -> String {
    let h = host.trim_end_matches(".duckdns.org");
    // sub.name.duckdns.org -> name
    h.rsplit('.').next().unwrap_or(h).to_string()
}

fn duck_call(url: &str) -> Result<String> {
    let r = http::get(url, &[], &[])?;
    let body = r.body.trim().to_string();
    if !r.ok() || !body.starts_with("OK") {
        bail!("DuckDNS refused ({}): {}", r.status, body);
    }
    Ok(body.lines().next().unwrap_or("OK").to_string())
}

fn duck_update(token: &str, u: &Update) -> Result<String> {
    if u.ipv6_prefix.is_some() && u.ipv6.is_none() {
        bail!("DuckDNS cannot take an IPv6 prefix, only a full address");
    }
    let mut url = format!(
        "https://www.duckdns.org/update?domains={}&token={}",
        enc(&duck_domain(&u.host)),
        enc(token)
    );
    match u.ipv4.as_deref() {
        Some("auto") => url.push_str("&ip="), // empty = the address the request comes from
        Some(v4) => url.push_str(&format!("&ip={}", enc(v4))),
        None => {}
    }
    if let Some(v6) = &u.ipv6 {
        url.push_str(&format!("&ipv6={}", enc(v6)));
    }
    duck_call(&url)
}

fn duck_txt(token: &str, fqdn: &str, value: Option<&str>) -> Result<()> {
    let mut url = format!(
        "https://www.duckdns.org/update?domains={}&token={}&txt={}",
        enc(&duck_domain(fqdn)),
        enc(token),
        enc(value.unwrap_or(""))
    );
    if value.is_none() {
        url.push_str("&clear=true");
    }
    duck_call(&url).map(|_| ())
}

// ----------------------------------------------------------- cloudflare

const CF: &str = "https://api.cloudflare.com/client/v4";

fn cf_call(token: &str, method: &str, path: &str, body: Option<&str>) -> Result<serde_json::Value> {
    let auth = format!("Bearer {token}");
    let h = [
        ("Authorization", auth.as_str()),
        ("Content-Type", "application/json"),
    ];
    let r = http::request(method, &format!("{CF}{path}"), &h, body, &[])?;
    let v = json(&r)?;
    if v["success"].as_bool() != Some(true) {
        bail!(
            "Cloudflare: {}",
            v["errors"][0]["message"]
                .as_str()
                .unwrap_or("request refused")
        );
    }
    Ok(v)
}

/// Longest suffix of `fqdn` that is a zone on this account.
pub(crate) fn cf_zone(token: &str, fqdn: &str) -> Result<String> {
    let parts: Vec<&str> = fqdn.split('.').collect();
    for i in 0..parts.len().saturating_sub(1) {
        let cand = parts[i..].join(".");
        let v = cf_call(token, "GET", &format!("/zones?name={}", enc(&cand)), None)?;
        if let Some(id) = v["result"][0]["id"].as_str() {
            return Ok(id.to_string());
        }
    }
    bail!("no Cloudflare zone of yours contains {fqdn}")
}

fn cf_upsert(token: &str, zone: &str, typ: &str, name: &str, content: &str) -> Result<()> {
    let v = cf_call(
        token,
        "GET",
        &format!("/zones/{zone}/dns_records?type={typ}&name={}", enc(name)),
        None,
    )?;
    let body = serde_json::json!({"type":typ,"name":name,"content":content,"ttl":120}).to_string();
    match v["result"][0]["id"].as_str() {
        Some(id) => cf_call(
            token,
            "PUT",
            &format!("/zones/{zone}/dns_records/{id}"),
            Some(&body),
        ),
        None => cf_call(
            token,
            "POST",
            &format!("/zones/{zone}/dns_records"),
            Some(&body),
        ),
    }
    .map(|_| ())
}

/// `*.host` as a CNAME to `host`, unless that wildcard exists already. `true` = added.
pub(crate) fn cf_wildcard(token: &str, host: &str) -> Result<bool> {
    let zone = cf_zone(token, host)?;
    let name = format!("*.{host}");
    let v = cf_call(
        token,
        "GET",
        &format!("/zones/{zone}/dns_records?name={}", enc(&name)),
        None,
    )?;
    let taken = v["result"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|r| matches!(r["type"].as_str(), Some("A" | "AAAA" | "CNAME")));
    if !taken {
        cf_upsert(token, &zone, "CNAME", &name, host)?;
    }
    Ok(!taken)
}

fn cf_update(token: &str, u: &Update) -> Result<String> {
    if u.ipv6_prefix.is_some() && u.ipv6.is_none() {
        bail!("Cloudflare has no IPv6 prefix mode: choose 'address' instead");
    }
    let zone = cf_zone(token, &u.host)?;
    let mut done = vec![];
    if let Some(v4) = u.ipv4.as_deref().filter(|v| *v != "auto") {
        cf_upsert(token, &zone, "A", &u.host, v4)?;
        done.push(format!("A {v4}"));
    }
    if let Some(v6) = &u.ipv6 {
        cf_upsert(token, &zone, "AAAA", &u.host, v6)?;
        done.push(format!("AAAA {v6}"));
    }
    Ok(done.join(", "))
}

fn cf_txt(token: &str, fqdn: &str, value: Option<&str>) -> Result<()> {
    let zone = cf_zone(token, fqdn)?;
    match value {
        Some(v) => {
            let body =
                serde_json::json!({"type":"TXT","name":fqdn,"content":v,"ttl":60}).to_string();
            cf_call(
                token,
                "POST",
                &format!("/zones/{zone}/dns_records"),
                Some(&body),
            )
            .map(|_| ())
        }
        None => {
            let v = cf_call(
                token,
                "GET",
                &format!("/zones/{zone}/dns_records?type=TXT&name={}", enc(fqdn)),
                None,
            )?;
            for r in v["result"].as_array().into_iter().flatten() {
                if let Some(id) = r["id"].as_str() {
                    let _ = cf_call(
                        token,
                        "DELETE",
                        &format!("/zones/{zone}/dns_records/{id}"),
                        None,
                    );
                }
            }
            Ok(())
        }
    }
}
