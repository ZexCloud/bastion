//! S3 and everything that speaks it. Requests are signed here (Signature Version 4), as older
//! versions of curl do that wrongly.

use super::{CURL, File, Remote, curl};
use crate::{
    http::{enc, quote},
    router::{element, elements},
};
use anyhow::{Result, bail};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::path::Path;

/// More has to be sent in pieces, which is not done here.
const MOST: u64 = 5 << 30;

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn mac(key: &[u8], text: &str) -> Vec<u8> {
    let mut m = Hmac::<Sha256>::new_from_slice(key).expect("any length is fine");
    m.update(text.as_bytes());
    m.finalize().into_bytes().to_vec()
}

/// What is asked for. `query` is sorted and encoded already.
pub(super) struct Ask<'a> {
    pub method: &'a str,
    pub host: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    /// `20261226T030000Z`
    pub time: &'a str,
    pub payload: &'a str,
}

/// The `Authorization` header.
pub(super) fn sign(a: &Ask, region: &str, id: &str, secret: &str) -> String {
    let day = &a.time[..8];
    let names = "host;x-amz-content-sha256;x-amz-date";
    let text = format!(
        "{}\n{}\n{}\nhost:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\n\n{names}\n{}",
        a.method, a.path, a.query, a.host, a.payload, a.time, a.payload
    );
    let scope = format!("{day}/{region}/s3/aws4_request");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{scope}\n{}",
        a.time,
        hex(&Sha256::digest(text.as_bytes()))
    );
    let mut k = mac(format!("AWS4{secret}").as_bytes(), day);
    for s in [region, "s3", "aws4_request"] {
        k = mac(&k, s);
    }
    format!(
        "AWS4-HMAC-SHA256 Credential={id}/{scope}, SignedHeaders={names}, Signature={}",
        hex(&mac(&k, &to_sign))
    )
}

fn request(r: &Remote, method: &str, key: &str, query: &str, more: &str) -> Result<String> {
    let (scheme, rest) = r.at.split_once("://").unwrap_or(("https", &r.at));
    let host = rest.trim_end_matches('/');
    let parts = r.parts();
    let mut path = format!("/{}", enc(parts[0]));
    for p in key.split('/').filter(|p| !p.is_empty()) {
        path += &format!("/{}", enc(p));
    }
    let time = std::process::Command::new("date")
        .args(["-u", "+%Y%m%dT%H%M%SZ"])
        .output()?;
    let time = String::from_utf8_lossy(&time.stdout).trim().to_string();
    if time.len() != 16 {
        bail!("the time is not known");
    }
    let payload = "UNSIGNED-PAYLOAD";
    let region = if r.region.is_empty() {
        "us-east-1"
    } else {
        &r.region
    };
    let auth = sign(
        &Ask {
            method,
            host,
            path: &path,
            query,
            time: &time,
            payload,
        },
        region,
        &r.user,
        &r.secret,
    );
    let q = if query.is_empty() {
        String::new()
    } else {
        format!("?{query}")
    };
    let mut c = format!(
        "{CURL}url = {}\nheader = {}\nheader = \"x-amz-date: {time}\"\nheader = \"x-amz-content-sha256: {payload}\"\n{more}",
        quote(&format!("{scheme}://{host}{path}{q}")),
        quote(&format!("Authorization: {auth}")),
    );
    if method != "PUT" {
        c += &format!("request = {}\n", quote(method));
    }
    if r.any_cert {
        c += "insecure\n";
    }
    let (status, body) = curl(&c)?;
    if (200..300).contains(&status) {
        return Ok(body);
    }
    bail!(
        "{}",
        match element(&body, "Code").as_deref() {
            Some("NoSuchBucket") => format!("there is no bucket '{}'", parts[0]),
            Some("InvalidAccessKeyId" | "SignatureDoesNotMatch") =>
                "wrong access key or secret".into(),
            Some("AccessDenied") => "this key may not do that there".into(),
            Some("AuthorizationHeaderMalformed") => format!(
                "wrong region{}",
                element(&body, "Region").map_or(String::new(), |r| format!(", it is {r}"))
            ),
            Some(c) => element(&body, "Message").unwrap_or_else(|| c.to_string()),
            None => format!("the server answered HTTP {status}"),
        }
    )
}

fn prefix(r: &Remote) -> String {
    r.parts()[1..].iter().map(|p| format!("{p}/")).collect()
}

pub fn put(r: &Remote, file: &Path, name: &str) -> Result<()> {
    if std::fs::metadata(file)?.len() > MOST {
        bail!("S3 takes files of at most 5 GB in one piece, and this backup is larger");
    }
    let f = format!("upload-file = {}\n", quote(&file.display().to_string()));
    request(r, "PUT", &(prefix(r) + name), "", &f).map(|_| ())
}

pub fn list(r: &Remote) -> Result<Vec<File>> {
    let (pre, mut v, mut more) = (prefix(r), vec![], String::new());
    loop {
        // in the order of the alphabet, as the signature wants it
        let next = if more.is_empty() {
            String::new()
        } else {
            format!("continuation-token={}&", enc(&more))
        };
        let x = request(
            r,
            "GET",
            "",
            &format!("{next}delimiter=%2F&list-type=2&prefix={}", enc(&pre)),
            "",
        )?;
        for c in elements(&x, "Contents") {
            let Some(k) = element(c, "Key") else { continue };
            if let Some(name) = k.strip_prefix(&pre).filter(|n| !n.is_empty()) {
                v.push(File {
                    name: name.into(),
                    size: element(c, "Size").and_then(|s| s.parse().ok()).unwrap_or(0),
                });
            }
        }
        match element(&x, "NextContinuationToken") {
            Some(t) if t != more => more = t,
            _ => return Ok(v),
        }
    }
}

pub fn get(r: &Remote, name: &str, to: &Path) -> Result<()> {
    let o = format!("output = {}\n", quote(&to.display().to_string()));
    request(r, "GET", &(prefix(r) + name), "", &o).map(|_| ())
}

pub fn delete(r: &Remote, name: &str) -> Result<()> {
    request(r, "DELETE", &(prefix(r) + name), "", "").map(|_| ())
}
