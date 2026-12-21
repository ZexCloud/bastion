//! Certificates through ACME (RFC 8555) with the DNS-01 challenge.
//!
//! Why DNS-01: it needs no inbound port at all, so it works behind a home ISP and CG-NAT, and it
//! is the only challenge that can issue wildcard certificates. The proof is a TXT record at
//! `_acme-challenge.<domain>`, which Bastion publishes through one of its DNS accounts
//! (dynv6, DuckDNS, Cloudflare, or your own command).
//!
//! Pure Rust crypto (P-256 keys, ES256 signatures); HTTP goes through curl like the rest of
//! Bastion. The result is a `fullchain.pem` + PKCS#8 `privkey.pem` that rpxy hot-reloads.

use crate::{
    config::Config,
    dnsprov::{Account, Provider},
    http,
    paths::{Home, write_private},
};
use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use hmac::{Hmac, Mac};
use p256::{
    ecdsa::{Signature, SigningKey, signature::Signer},
    pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey, LineEnding},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::PathBuf;

pub const CAS: [&str; 4] = ["letsencrypt", "letsencrypt-staging", "zerossl", "custom"];

fn yes() -> bool {
    true
}
fn thirty() -> u64 {
    30
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CertEntry {
    /// Short label, also the folder name under `acme/certs/`.
    pub name: String,
    /// Names on the certificate, e.g. `example.org`, `*.example.org`
    pub domains: Vec<String>,
    /// One of [`CAS`]
    pub ca: String,
    /// ACME directory URL when `ca = "custom"`
    #[serde(default)]
    pub directory: String,
    /// Extra root certificate to trust for a private CA (curl `--cacert`)
    #[serde(default)]
    pub ca_file: String,
    /// External account binding for custom CAs (ZeroSSL gets its own automatically)
    #[serde(default)]
    pub eab_kid: String,
    #[serde(default)]
    pub eab_hmac_key: String,
    pub email: String,
    /// DNS account used to publish the challenge records
    pub account: String,
    /// Seconds to wait after publishing the TXT records before asking the CA to check
    #[serde(default = "thirty")]
    pub propagation_secs: u64,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// created for a Ports entry; removed with it. Editing it by hand makes it yours.
    #[serde(default)]
    pub auto: bool,
    /// label that ties things together, see `groups`
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub group: String,
}

impl CertEntry {
    pub fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty()
            || !self
                .name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            bail!("name: letters, digits, - and _ only");
        }
        if self.domains.is_empty() {
            bail!("at least one domain is required");
        }
        for d in &self.domains {
            let base = d.strip_prefix("*.").unwrap_or(d);
            if base.contains('*')
                || !base.contains('.')
                || base.starts_with('.')
                || base.ends_with('.')
                || !base
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
            {
                bail!("'{d}' is not a valid domain (use example.org or *.example.org)");
            }
        }
        // Let's Encrypt needs no contact address; ZeroSSL creates its credentials from one
        if (!self.email.is_empty() || self.ca == "zerossl") && !self.email.contains('@') {
            bail!("a contact email is required (the CA writes to it about expiry problems)");
        }
        if !CAS.contains(&self.ca.as_str()) {
            bail!("unknown CA");
        }
        if self.ca == "custom" && !self.directory.starts_with("https://") {
            bail!("a custom CA needs its ACME directory URL (https://...)");
        }
        Ok(())
    }

    pub fn dir(&self, h: &Home) -> PathBuf {
        h.acme_dir().join("certs").join(&self.name)
    }
    pub fn cert_path(&self, h: &Home) -> PathBuf {
        self.dir(h).join("fullchain.pem")
    }
    pub fn key_path(&self, h: &Home) -> PathBuf {
        self.dir(h).join("privkey.pem")
    }
    fn meta_path(&self, h: &Home) -> PathBuf {
        self.dir(h).join("meta.json")
    }

    /// Does this certificate cover `host` (exact name, or one label under a wildcard)?
    pub fn covers(&self, host: &str) -> bool {
        self.domains.iter().any(|d| match d.strip_prefix("*.") {
            Some(base) => host
                .strip_suffix(base)
                .and_then(|p| p.strip_suffix('.'))
                .is_some_and(|label| !label.is_empty() && !label.contains('.')),
            None => d.eq_ignore_ascii_case(host),
        })
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Meta {
    pub ok: bool,
    /// unix seconds
    pub tried: u64,
    pub issued: u64,
    pub not_after: u64,
    pub message: String,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub ca: String,
    #[serde(default)]
    pub failures: u32,
}

pub fn meta(h: &Home, e: &CertEntry) -> Option<Meta> {
    std::fs::read_to_string(e.meta_path(h))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
}

fn save_meta(h: &Home, e: &CertEntry, m: &Meta) {
    let _ = std::fs::create_dir_all(e.dir(h));
    let _ = std::fs::write(
        e.meta_path(h),
        serde_json::to_string_pretty(m).unwrap_or_default(),
    );
}

/// There is a certificate on disk that has not run out. A failed renewal does not take it away.
pub fn usable(h: &Home, e: &CertEntry) -> bool {
    meta(h, e).is_some_and(|m| m.not_after > crate::ddns::now())
}

/// Issued by Let's Encrypt's test server, which browsers do not trust.
pub fn is_test(h: &Home, e: &CertEntry) -> bool {
    let from = meta(h, e).map(|m| m.ca).filter(|c| !c.is_empty());
    from.as_deref().unwrap_or(&e.ca) == "letsencrypt-staging"
}

/// The certificate to serve `host` with: switched on and usable, a real one before a test one.
pub fn best<'a>(h: &Home, cfg: &'a Config, host: &str) -> Option<&'a CertEntry> {
    let host = host.trim().to_lowercase();
    cfg.certs
        .iter()
        .filter(|c| c.enabled && c.covers(&host) && usable(h, c))
        .min_by_key(|c| is_test(h, c))
}

/// Switch a certificate on or off. Off keeps the entry and its files, but no site uses it and it is
/// not renewed. Doing that to one Bastion made makes it yours, so it is not cleaned up later.
pub fn set_enabled(cfg: &mut Config, i: usize, on: bool) {
    if !on && cfg.certs[i].auto {
        let group = crate::groups::of(cfg, crate::groups::Class::Cert, i);
        cfg.certs[i].group = group.into_iter().next().unwrap_or_default();
        cfg.certs[i].auto = false;
    }
    cfg.certs[i].enabled = on;
}

const DAY: u64 = 86400;

/// Is it time to (re)issue? Renews 30 days before expiry, immediately when the settings changed,
/// and backs off after failures so a broken setup does not hammer the CA's rate limits.
pub fn due(h: &Home, e: &CertEntry, now: u64) -> bool {
    let have = e.cert_path(h).is_file() && e.key_path(h).is_file();
    let Some(m) = meta(h, e) else {
        return true;
    };
    let mut want = e.domains.clone();
    want.sort();
    let mut got = m.domains.clone();
    got.sort();
    let same = want == got && m.ca == e.ca;
    if m.ok && have && same {
        // 30 days before expiry, or a third of the lifetime for short-lived certificates
        let life = m.not_after.saturating_sub(m.issued);
        let before = (30 * DAY).min(life / 3);
        return now + before >= m.not_after;
    }
    let wait = match m.failures {
        0 => 0,
        1 => 600,
        2 => 3600,
        _ => 6 * 3600,
    };
    now.saturating_sub(m.tried) >= wait
}

// ------------------------------------------------------------------ DER / CSR

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut o = vec![tag];
    let n = content.len();
    if n < 128 {
        o.push(n as u8);
    } else if n < 256 {
        o.extend([0x81, n as u8]);
    } else {
        o.extend([0x82, (n >> 8) as u8, n as u8]);
    }
    o.extend(content);
    o
}

/// A PKCS#10 certification request for `names` (all as subject alternative names).
pub fn csr_der(key: &SigningKey, names: &[String]) -> Result<Vec<u8>> {
    let spki = key
        .verifying_key()
        .to_public_key_der()
        .map_err(|e| anyhow::anyhow!("public key: {e}"))?;
    let san: Vec<u8> = names.iter().flat_map(|n| tlv(0x82, n.as_bytes())).collect();
    let ext = tlv(
        0x30,
        &[tlv(0x06, &[0x55, 0x1d, 0x11]), tlv(0x04, &tlv(0x30, &san))].concat(),
    );
    let attr = tlv(
        0x30,
        &[
            tlv(
                0x06,
                &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e],
            ),
            tlv(0x31, &tlv(0x30, &ext)),
        ]
        .concat(),
    );
    let cn = &names[0];
    let subject = if cn.len() <= 64 {
        tlv(
            0x30,
            &tlv(
                0x31,
                &tlv(
                    0x30,
                    &[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x0c, cn.as_bytes())].concat(),
                ),
            ),
        )
    } else {
        tlv(0x30, &[])
    };
    let info = tlv(
        0x30,
        &[
            tlv(0x02, &[0]),
            subject,
            spki.as_bytes().to_vec(),
            tlv(0xa0, &attr),
        ]
        .concat(),
    );
    let sig: Signature = key.sign(&info);
    let sig_der = sig.to_der();
    let alg = tlv(
        0x30,
        &tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]),
    );
    let bits = tlv(0x03, &[&[0u8][..], sig_der.as_bytes()].concat());
    Ok(tlv(0x30, &[info, alg, bits].concat()))
}

// ------------------------------------------------------------------ ACME client

fn b64(b: &[u8]) -> String {
    B64.encode(b)
}

struct Client {
    key: SigningKey,
    kid: Option<String>,
    nonce: Option<String>,
    new_nonce: String,
    ca_file: String,
}

impl Client {
    fn extra(&self) -> Vec<&str> {
        if self.ca_file.is_empty() {
            vec![]
        } else {
            vec!["--cacert", self.ca_file.as_str()]
        }
    }

    fn jwk(&self) -> serde_json::Value {
        let p = self.key.verifying_key().to_encoded_point(false);
        serde_json::json!({
            "crv": "P-256",
            "kty": "EC",
            "x": b64(p.x().expect("x")),
            "y": b64(p.y().expect("y")),
        })
    }

    /// RFC 7638 thumbprint, used in the key authorization.
    fn thumbprint(&self) -> String {
        let j = self.jwk();
        let canon = format!(
            r#"{{"crv":"P-256","kty":"EC","x":{},"y":{}}}"#,
            j["x"], j["y"]
        );
        b64(&Sha256::digest(canon.as_bytes()))
    }

    fn fresh_nonce(&mut self) -> Result<String> {
        if let Some(n) = self.nonce.take() {
            return Ok(n);
        }
        let (_, h) = http::request_h("HEAD", &self.new_nonce, &[], None, &self.extra())?;
        h.into_iter()
            .find(|(k, _)| k == "replay-nonce")
            .map(|(_, v)| v)
            .context("the CA sent no nonce")
    }

    /// Signed POST. `payload = None` is a POST-as-GET.
    fn post(
        &mut self,
        url: &str,
        payload: Option<&serde_json::Value>,
    ) -> Result<(http::Resp, Vec<(String, String)>)> {
        for attempt in 0..2 {
            let nonce = self.fresh_nonce()?;
            let mut prot = serde_json::json!({"alg":"ES256","nonce":nonce,"url":url});
            match &self.kid {
                Some(k) => prot["kid"] = k.clone().into(),
                None => prot["jwk"] = self.jwk(),
            }
            let p64 = b64(prot.to_string().as_bytes());
            let pl64 = payload.map_or(String::new(), |p| b64(p.to_string().as_bytes()));
            let sig: Signature = self.key.sign(format!("{p64}.{pl64}").as_bytes());
            let body = serde_json::json!({"protected":p64,"payload":pl64,"signature":b64(&sig.to_bytes())});
            let (r, h) = http::request_h(
                "POST",
                url,
                &[("Content-Type", "application/jose+json")],
                Some(&body.to_string()),
                &self.extra(),
            )?;
            self.nonce = h
                .iter()
                .find(|(k, _)| k == "replay-nonce")
                .map(|(_, v)| v.clone());
            if r.status == 400 && r.body.contains("badNonce") && attempt == 0 {
                continue;
            }
            if !(200..300).contains(&r.status) {
                let detail = serde_json::from_str::<serde_json::Value>(&r.body)
                    .ok()
                    .and_then(|v| v["detail"].as_str().map(String::from))
                    .unwrap_or_else(|| r.body.chars().take(200).collect());
                bail!("the CA answered {}: {detail}", r.status);
            }
            return Ok((r, h));
        }
        bail!("the CA kept rejecting the nonce")
    }
}

fn dir_url(e: &CertEntry) -> String {
    match e.ca.as_str() {
        "letsencrypt" => "https://acme-v02.api.letsencrypt.org/directory".into(),
        "letsencrypt-staging" => "https://acme-staging-v02.api.letsencrypt.org/directory".into(),
        "zerossl" => "https://acme.zerossl.com/v2/DV90".into(),
        _ => e.directory.clone(),
    }
}

/// ZeroSSL hands out account-binding credentials for an email address, no sign-up needed.
fn zerossl_eab(email: &str) -> Result<(String, String)> {
    let r = http::request(
        "POST",
        "https://api.zerossl.com/acme/eab-credentials-email",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        Some(&format!("email={}", http::enc(email))),
        &[],
    )?;
    let v: serde_json::Value =
        serde_json::from_str(&r.body).context("ZeroSSL sent unreadable JSON")?;
    match (v["eab_kid"].as_str(), v["eab_hmac_key"].as_str()) {
        (Some(k), Some(h)) => Ok((k.into(), h.into())),
        _ => bail!(
            "ZeroSSL refused to create account credentials: {}",
            r.body.chars().take(200).collect::<String>()
        ),
    }
}

fn account_file(h: &Home, e: &CertEntry) -> PathBuf {
    let id = b64(&Sha256::digest(
        format!("{}|{}", dir_url(e), e.email).as_bytes(),
    ))[..16]
        .to_string();
    h.acme_dir().join("accounts").join(format!("{id}.json"))
}

/// Create (or load) the ACME account for this CA and email.
fn account(h: &Home, e: &CertEntry, c: &mut Client, new_account: &str) -> Result<()> {
    let f = account_file(h, e);
    if let Ok(s) = std::fs::read_to_string(&f) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&s) {
            if let (Some(pem), Some(kid)) = (v["key"].as_str(), v["kid"].as_str()) {
                if let Ok(k) = SigningKey::from_pkcs8_pem(pem) {
                    c.key = k;
                    c.kid = Some(kid.to_string());
                    return Ok(());
                }
            }
        }
    }
    let mut payload = serde_json::json!({ "termsOfServiceAgreed": true });
    if !e.email.is_empty() {
        payload["contact"] = serde_json::json!([format!("mailto:{}", e.email)]);
    }
    // your own credentials win (an existing ZeroSSL account); ZeroSSL alone can mint some from an email
    let eab = match (e.ca.as_str(), e.eab_kid.as_str()) {
        (_, k) if !k.is_empty() => Some((k.to_string(), e.eab_hmac_key.clone())),
        ("zerossl", _) => Some(zerossl_eab(&e.email)?),
        _ => None,
    };
    if let Some((kid, hmac_key)) = eab {
        let key = B64
            .decode(hmac_key.trim_end_matches('='))
            .or_else(|_| {
                use base64::engine::general_purpose::STANDARD_NO_PAD;
                STANDARD_NO_PAD.decode(hmac_key.trim_end_matches('='))
            })
            .context("the EAB HMAC key is not valid base64")?;
        let prot = serde_json::json!({"alg":"HS256","kid":kid,"url":new_account});
        let p64 = b64(prot.to_string().as_bytes());
        let pl64 = b64(c.jwk().to_string().as_bytes());
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key).context("bad HMAC key")?;
        mac.update(format!("{p64}.{pl64}").as_bytes());
        payload["externalAccountBinding"] = serde_json::json!({
            "protected": p64, "payload": pl64, "signature": b64(&mac.finalize().into_bytes()),
        });
    }
    let (_, hdr) = c.post(new_account, Some(&payload))?;
    let kid = hdr
        .into_iter()
        .find(|(k, _)| k == "location")
        .map(|(_, v)| v)
        .context("the CA did not return an account address")?;
    c.kid = Some(kid.clone());
    let pem = c
        .key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| anyhow::anyhow!("key: {e}"))?;
    std::fs::create_dir_all(f.parent().unwrap())?;
    write_private(
        &f,
        &serde_json::json!({"key": pem.as_str(), "kid": kid}).to_string(),
    )?;
    Ok(())
}

fn txt_name(domain: &str) -> String {
    format!(
        "_acme-challenge.{}",
        domain.strip_prefix("*.").unwrap_or(domain)
    )
}

/// Get a certificate for `e` and write it into its folder. `log` receives progress lines.
pub fn issue(h: &Home, cfg: &Config, e: &CertEntry, log: &mut dyn FnMut(&str)) -> Result<Meta> {
    e.validate()?;
    let acct: &Account = cfg
        .dns_accounts
        .iter()
        .find(|a| a.name == e.account)
        .with_context(|| format!("no DNS account called '{}'", e.account))?;
    if !acct.kind.can_txt() {
        bail!(
            "DNS account '{}' cannot publish TXT records (a URL account only updates addresses)",
            acct.name
        );
    }
    let dir = http_get_directory(&dir_url(e), &e.ca_file)?;
    let (new_nonce, new_account, new_order) = (
        dir["newNonce"]
            .as_str()
            .context("directory has no newNonce")?
            .to_string(),
        dir["newAccount"]
            .as_str()
            .context("directory has no newAccount")?
            .to_string(),
        dir["newOrder"]
            .as_str()
            .context("directory has no newOrder")?
            .to_string(),
    );
    let mut c = Client {
        key: SigningKey::random(&mut rand_core::OsRng),
        kid: None,
        nonce: None,
        new_nonce,
        ca_file: e.ca_file.clone(),
    };
    log("talking to the CA");
    account(h, e, &mut c, &new_account)?;

    let idents: Vec<serde_json::Value> = e
        .domains
        .iter()
        .map(|d| serde_json::json!({"type":"dns","value":d}))
        .collect();
    let (r, hdr) = c.post(
        &new_order,
        Some(&serde_json::json!({"identifiers": idents})),
    )?;
    let order_url = hdr
        .iter()
        .find(|(k, _)| k == "location")
        .map(|(_, v)| v.clone())
        .context("the CA did not return an order address")?;
    let order: serde_json::Value = serde_json::from_str(&r.body)?;
    let authzs: Vec<String> = order["authorizations"]
        .as_array()
        .context("order without authorizations")?
        .iter()
        .filter_map(|a| a.as_str().map(String::from))
        .collect();
    let finalize = order["finalize"]
        .as_str()
        .context("order without finalize")?
        .to_string();

    // collect what has to be proven
    struct Todo {
        challenge_url: String,
        name: String,
        value: String,
    }
    let mut todos: Vec<Todo> = vec![];
    for a in &authzs {
        let (r, _) = c.post(a, None)?;
        let v: serde_json::Value = serde_json::from_str(&r.body)?;
        if v["status"] == "valid" {
            continue;
        }
        let domain = v["identifier"]["value"].as_str().unwrap_or("").to_string();
        let ch = v["challenges"]
            .as_array()
            .and_then(|l| l.iter().find(|c| c["type"] == "dns-01"))
            .with_context(|| format!("the CA offers no DNS challenge for {domain}"))?;
        let token = ch["token"].as_str().context("challenge without token")?;
        let keyauth = format!("{token}.{}", c.thumbprint());
        todos.push(Todo {
            challenge_url: ch["url"]
                .as_str()
                .context("challenge without url")?
                .to_string(),
            name: txt_name(&domain),
            value: b64(&Sha256::digest(keyauth.as_bytes())),
        });
    }

    // publish, wait, trigger, poll, always clean up
    let mut by_name: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for t in &todos {
        by_name.entry(&t.name).or_default().push(&t.value);
    }
    if matches!(acct.kind, Provider::Duckdns { .. }) && by_name.values().any(|v| v.len() > 1) {
        bail!(
            "DuckDNS holds a single TXT value per name, so a name and its wildcard cannot share one certificate there; issue them separately"
        );
    }
    let mut published: Vec<(&str, &str)> = vec![];
    let result = (|| -> Result<()> {
        for t in &todos {
            log(&format!("publishing {}", t.name));
            acct.kind.set_txt(&t.name, &t.value)?;
            published.push((&t.name, &t.value));
        }
        if !todos.is_empty() {
            log(&format!("waiting {}s for DNS", e.propagation_secs));
            std::thread::sleep(std::time::Duration::from_secs(e.propagation_secs));
        }
        for t in &todos {
            c.post(&t.challenge_url, Some(&serde_json::json!({})))?;
        }
        for a in &authzs {
            let mut tries = 0;
            loop {
                let (r, _) = c.post(a, None)?;
                let v: serde_json::Value = serde_json::from_str(&r.body)?;
                match v["status"].as_str() {
                    Some("valid") => break,
                    Some("pending") | Some("processing") if tries < 60 => {
                        tries += 1;
                        std::thread::sleep(std::time::Duration::from_secs(3));
                    }
                    other => {
                        let why = v["challenges"][0]["error"]["detail"]
                            .as_str()
                            .or_else(|| v["challenges"][1]["error"]["detail"].as_str())
                            .unwrap_or("");
                        bail!(
                            "the CA could not verify {}: {} {}",
                            v["identifier"]["value"].as_str().unwrap_or("?"),
                            other.unwrap_or("timeout"),
                            why
                        );
                    }
                }
            }
        }
        Ok(())
    })();
    for (n, v) in &published {
        let _ = acct.kind.clear_txt(n, v);
    }
    result?;

    // finalize with a fresh certificate key
    log("requesting the certificate");
    let cert_key = SigningKey::random(&mut rand_core::OsRng);
    let csr = csr_der(&cert_key, &e.domains)?;
    c.post(&finalize, Some(&serde_json::json!({"csr": b64(&csr)})))?;
    let mut cert_url = String::new();
    for _ in 0..60 {
        let (r, _) = c.post(&order_url, None)?;
        let v: serde_json::Value = serde_json::from_str(&r.body)?;
        match v["status"].as_str() {
            Some("valid") => {
                cert_url = v["certificate"]
                    .as_str()
                    .context("order without certificate")?
                    .to_string();
                break;
            }
            Some("processing") | Some("ready") | Some("pending") => {
                std::thread::sleep(std::time::Duration::from_secs(2))
            }
            other => bail!(
                "the order ended as {}: {}",
                other.unwrap_or("?"),
                r.body.chars().take(200).collect::<String>()
            ),
        }
    }
    if cert_url.is_empty() {
        bail!("the CA took too long to issue the certificate");
    }
    let (r, _) = c.post(&cert_url, None)?;
    let chain = r.body;
    let not_after = not_after(&chain)?;
    let key_pem = cert_key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| anyhow::anyhow!("key: {e}"))?;

    std::fs::create_dir_all(e.dir(h))?;
    write_private(&e.key_path(h), key_pem.as_str())?;
    write_private(&e.cert_path(h), &chain)?;
    let m = Meta {
        ok: true,
        tried: crate::ddns::now(),
        issued: crate::ddns::now(),
        not_after,
        message: "issued".into(),
        domains: e.domains.clone(),
        ca: e.ca.clone(),
        failures: 0,
    };
    save_meta(h, e, &m);
    log("done");
    Ok(m)
}

fn http_get_directory(url: &str, ca_file: &str) -> Result<serde_json::Value> {
    let extra: Vec<&str> = if ca_file.is_empty() {
        vec![]
    } else {
        vec!["--cacert", ca_file]
    };
    let r = http::get(url, &[], &extra)?;
    if !r.ok() {
        bail!("could not read the CA directory {url} (HTTP {})", r.status);
    }
    serde_json::from_str(&r.body).context("the CA directory is not JSON")
}

/// Expiry (unix seconds) of the first certificate in a PEM chain.
pub fn not_after(chain_pem: &str) -> Result<u64> {
    use x509_cert::{Certificate, der::DecodePem};
    let first = chain_pem
        .split_inclusive("-----END CERTIFICATE-----")
        .next()
        .context("no certificate in the answer")?;
    let cert = Certificate::from_pem(first.trim())
        .map_err(|e| anyhow::anyhow!("unreadable certificate: {e}"))?;
    Ok(cert
        .tbs_certificate
        .validity
        .not_after
        .to_unix_duration()
        .as_secs())
}

/// [`issue`] plus bookkeeping: records success or failure in the entry's meta file.
///
/// One request at a time: a CA answers two requests for the same names with one and the same order,
/// so the dashboard and the background process would spoil each other's. Whoever comes second waits
/// and takes the certificate the first one got.
pub fn issue_and_record(h: &Home, cfg: &Config, e: &CertEntry, log: &mut dyn FnMut(&str)) -> Meta {
    let since = crate::ddns::now();
    let _ = h.ensure();
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(h.run_dir().join("acme.lock"));
    if let Ok(l) = &lock
        && l.try_lock().is_err()
    {
        log("another certificate request is running, waiting for it");
        let _ = l.lock();
        if let Some(m) = meta(h, e)
            && m.ok
            && m.issued >= since
            && m.ca == e.ca
            && m.domains == e.domains
        {
            log("it brought this certificate");
            return m;
        }
    }
    match issue(h, cfg, e, log) {
        Ok(m) => m,
        Err(err) => {
            let prev = meta(h, e).unwrap_or_default();
            let m = Meta {
                ok: false,
                tried: crate::ddns::now(),
                message: format!("{err:#}"),
                failures: prev.failures + 1,
                // keep describing the certificate we still have
                issued: prev.issued,
                not_after: prev.not_after,
                domains: prev.domains,
                ca: prev.ca,
            };
            save_meta(h, e, &m);
            m
        }
    }
}
