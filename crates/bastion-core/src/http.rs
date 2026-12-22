//! Tiny HTTP client on top of the system `curl`. Secrets (tokens) go through curl's config on
//! stdin, never on the command line where other users could read them from /proc.

use anyhow::{Context, Result, bail};
use std::io::Write;
use std::process::{Command, Stdio};

#[derive(Debug, Clone)]
pub struct Resp {
    pub status: u16,
    pub body: String,
}

impl Resp {
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// Quote a value for curl's `-K` config file.
fn cq(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// `extra` are additional curl flags such as `-4` or `-6`.
pub fn request(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
    extra: &[&str],
) -> Result<Resp> {
    request_h(method, url, headers, body, extra).map(|(r, _)| r)
}

/// Like [`request`] but also returns the response headers (names lower-cased).
pub fn request_h(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
    extra: &[&str],
) -> Result<(Resp, Vec<(String, String)>)> {
    let mut cfg = String::new();
    cfg.push_str("silent\nshow-error\nmax-time = 30\n");
    cfg.push_str(&format!("url = {}\n", cq(url)));
    cfg.push_str(&format!("request = {}\n", cq(method)));
    for (k, v) in headers {
        cfg.push_str(&format!("header = {}\n", cq(&format!("{k}: {v}"))));
    }
    if let Some(b) = body {
        cfg.push_str(&format!("data = {}\n", cq(b)));
    }
    cfg.push_str("include\nwrite-out = \"\\n%{http_code}\"\n");
    let mut child = Command::new("curl")
        .args(["--config", "-"])
        // after the config, so that they win over it
        .args(extra)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("curl is required for DNS updates")?;
    child.stdin.take().unwrap().write_all(cfg.as_bytes())?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!("{}", String::from_utf8_lossy(&out.stderr).trim());
    }
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let (mut rest, code) = text.rsplit_once('\n').unwrap_or(("", &text));
    // with `include` the answer is "headers CRLFCRLF body", possibly several header blocks (100-continue, proxies)
    let mut headers = vec![];
    while rest.starts_with("HTTP/") {
        let (head, tail) = match rest.split_once("\r\n\r\n") {
            Some(x) => x,
            None => (rest, ""),
        };
        headers.clear();
        for l in head.lines().skip(1) {
            if let Some((k, v)) = l.split_once(':') {
                headers.push((k.trim().to_lowercase(), v.trim().to_string()));
            }
        }
        rest = tail;
    }
    Ok((
        Resp {
            status: code.trim().parse().unwrap_or(0),
            body: rest.to_string(),
        },
        headers,
    ))
}

pub fn get(url: &str, headers: &[(&str, &str)], extra: &[&str]) -> Result<Resp> {
    request("GET", url, headers, None, extra)
}

/// Percent-encode a query value.
pub fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            b => format!("%{b:02X}"),
        })
        .collect()
}
