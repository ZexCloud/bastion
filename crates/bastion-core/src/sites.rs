//! Websites Bastion hosts itself: a folder of files behind a name. The background process serves
//! all of them on one loopback port, told apart by the `Host` header; rpxy in front does HTTPS.
//!
//! A folder with an `index.html` is a normal website; one without shows a plain list of its files,
//! which is enough to hand something to a friend. Hidden files, backup copies, and links that lead out of the
//! folder, are never served.

use crate::{
    config::Config,
    paths::Home,
    ports::{Expose, Kind},
};
use anyhow::{Context, Result, bail};
use axum::{
    Router,
    body::Body,
    extract::{Request, State},
    http::{HeaderMap, Method, StatusCode, header},
    response::{Html, IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::SystemTime,
};
use tower_http::services::ServeFile;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct SitesConfig {
    /// loopback port the pages are served on, behind the HTTP proxy
    pub port: u16,
}

impl Default for SitesConfig {
    fn default() -> Self {
        Self { port: 8911 }
    }
}

/// The settings a hosted site has on top of an ordinary Ports row (whose target is the folder).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SiteOptions {
    /// visitors must type this (any user name); empty = public
    pub password: String,
}

/// Where the proxy finds the site server.
pub fn upstream(cfg: &Config) -> String {
    format!("127.0.0.1:{}", cfg.sites.port)
}

pub fn has_sites(cfg: &Config) -> bool {
    cfg.ports.iter().any(|e| e.kind == Kind::Site && e.active())
}

/// Bastion's own place for a site's files.
pub fn default_folder(h: &Home, hostname: &str) -> PathBuf {
    h.root.join("sites").join(hostname)
}

/// Turn what was typed into a folder that is safe to publish. It has to exist.
pub fn check_folder(h: &Home, typed: &str) -> Result<PathBuf> {
    let t = typed.trim();
    let user_home = std::env::var_os("HOME").map(PathBuf::from);
    let p = match (t.strip_prefix("~/"), &user_home) {
        (Some(rest), Some(u)) => u.join(rest),
        _ => PathBuf::from(t),
    };
    if !p.is_absolute() {
        bail!("the folder must be a full path, e.g. /srv/mysite");
    }
    let p = p
        .canonicalize()
        .with_context(|| format!("cannot open {}", p.display()))?;
    if !p.is_dir() {
        bail!(
            "{} is a file; put it in a folder and pick that",
            p.display()
        );
    }
    let root = h.root.canonicalize().unwrap_or_else(|_| h.root.clone());
    let own = root.join("sites");
    let is_home = user_home
        .and_then(|u| u.canonicalize().ok())
        .is_some_and(|u| u.starts_with(&p));
    if is_home
        || root.starts_with(&p)
        || (p.starts_with(&root) && (!p.starts_with(&own) || p == own))
    {
        bail!(
            "{} holds private files (keys, tokens): pick a folder with only the site in it",
            p.display()
        );
    }
    Ok(p)
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn page(title: &str, body: &str) -> String {
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
  :root {{ color-scheme: light dark; }}
  body {{ font: 1.1rem/1.6 system-ui, sans-serif; max-width: 40rem; margin: 15vh auto; padding: 0 1.2rem; }}
  .text {{ white-space: pre-wrap; }}
  li {{ margin: .3rem 0; overflow-wrap: anywhere; }}
</style>
</head>
<body>
<h1>{title}</h1>
{body}
</body>
</html>
"#
    )
}

/// Write a first page, unless the folder already has one.
pub fn starter(folder: &Path, title: &str, text: &str) -> Result<()> {
    std::fs::create_dir_all(folder).with_context(|| format!("creating {}", folder.display()))?;
    let index = folder.join("index.html");
    if index.exists() {
        return Ok(());
    }
    let body = format!("<p class=\"text\">{}</p>", escape(text));
    std::fs::write(&index, page(&escape(title), &body))
        .with_context(|| format!("writing {}", index.display()))?;
    if crate::account::inside() {
        // who may open Bastion may also put files here
        use std::os::unix::fs::PermissionsExt;
        let set = |p: &Path, m| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m));
        set(folder, 0o2775)?;
        set(&index, 0o664)?;
    }
    Ok(())
}

// ---------------------------------------------------------------- server

/// Re-reads bastion.toml when it changes, so dashboard edits apply to the next request.
struct Live {
    home: Home,
    seen: Mutex<(Option<SystemTime>, Arc<Vec<Expose>>)>,
}

impl Live {
    fn sites(&self) -> Arc<Vec<Expose>> {
        let stamp = std::fs::metadata(self.home.config_file())
            .and_then(|m| m.modified())
            .ok();
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if (seen.0 != stamp || stamp.is_none())
            && let Ok(cfg) = Config::load(&self.home)
        {
            let v = cfg.ports.into_iter().filter(|e| e.kind == Kind::Site);
            *seen = (stamp, Arc::new(v.collect()));
        }
        seen.1.clone()
    }
}

fn say(code: StatusCode, title: &str, text: &str) -> Response {
    (code, Html(page(title, &format!("<p>{text}</p>")))).into_response()
}

fn not_found() -> Response {
    say(StatusCode::NOT_FOUND, "Not found", "There is nothing here.")
}

/// Compare without stopping at the first difference.
fn same(a: &str, b: &str) -> bool {
    use sha2::{Digest, Sha256};
    let (a, b) = (Sha256::digest(a), Sha256::digest(b));
    a.iter().zip(b.iter()).fold(0, |d, (x, y)| d | (x ^ y)) == 0
}

fn password_ok(headers: &HeaderMap, want: &str) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Basic "))
        .and_then(|v| B64.decode(v.trim()).ok())
        .and_then(|v| String::from_utf8(v).ok())
        .and_then(|v| v.split_once(':').map(|(_, p)| same(p, want)))
        .unwrap_or(false)
}

/// Names that are never served or listed: hidden files, and the copies people and editors leave
/// behind (`index.html.bak`, `index.bak.html`, `index.html~`), which nobody means to publish.
pub fn withheld(name: &str) -> bool {
    if name.starts_with('.') {
        return name != ".well-known";
    }
    if name.ends_with('~') || (name.starts_with('#') && name.ends_with('#')) {
        return true;
    }
    let lower = name.to_lowercase();
    let mut ext = lower.split('.').skip(1).collect::<Vec<_>>();
    // `.bak2`, `.old.1`
    if ext.len() > 1
        && ext
            .last()
            .is_some_and(|x| x.bytes().all(|b| b.is_ascii_digit()))
    {
        ext.pop();
    }
    let copy = |x: &str| {
        let x = x.trim_end_matches(|c: char| c.is_ascii_digit());
        ["bak", "backup", "old", "orig", "save"].contains(&x)
    };
    ext.iter().rev().take(2).any(|x| copy(x))
        || ext
            .last()
            .is_some_and(|x| ["swp", "swo", "swn", "tmp", "rej"].contains(x))
}

/// Backup copies lying in the top of a site's folder, so the owner can be told they stay private.
pub fn withheld_copies(folder: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(folder)
        .into_iter()
        .flatten()
        .flatten()
        .take(1000)
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| !n.starts_with('.') && withheld(n))
        .collect();
    v.sort();
    v
}

/// The file or folder a request path means, or `None` when it must not be served.
fn locate(root: &Path, path: &str) -> Option<PathBuf> {
    let path = percent_decode_str(path).decode_utf8().ok()?;
    let mut p = root.to_path_buf();
    for seg in path.split('/').filter(|s| !s.is_empty()) {
        if withheld(seg) || seg.contains(['\\', '\0']) {
            return None;
        }
        p.push(seg);
    }
    let real = p.canonicalize().ok()?;
    // a link may have a harmless name and still lead to something withheld
    let inside = real.strip_prefix(root).ok()?;
    let fine = inside
        .components()
        .all(|c| c.as_os_str().to_str().is_some_and(|n| !withheld(n)));
    fine.then_some(real)
}

const LINK: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

fn listing(dir: &Path, top: bool) -> Response {
    let mut names: Vec<(bool, String)> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| Some((!e.path().is_dir(), e.file_name().into_string().ok()?)))
        .filter(|(_, n)| !withheld(n))
        .collect();
    names.sort();
    let mut li = String::new();
    if !top {
        li.push_str("<li><a href=\"../\">..</a></li>\n");
    }
    for (file, n) in &names {
        let slash = if *file { "" } else { "/" };
        li.push_str(&format!(
            "<li><a href=\"./{}{slash}\">{}{slash}</a></li>\n",
            utf8_percent_encode(n, LINK),
            escape(n)
        ));
    }
    if li.is_empty() {
        li.push_str("<li>nothing here yet</li>");
    }
    Html(page("Files", &format!("<ul>\n{li}</ul>"))).into_response()
}

async fn serve(State(live): State<Arc<Live>>, req: Request) -> Response {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| req.uri().host())
        .unwrap_or("")
        .to_lowercase();
    let host = host.split(':').next().unwrap_or("");
    let sites = live.sites();
    let Some(site) = sites
        .iter()
        .find(|e| e.enabled && e.hostname.eq_ignore_ascii_case(host))
    else {
        return not_found();
    };
    if !site.active() {
        return say(
            StatusCode::GONE,
            "No longer here",
            "This page was shared for a limited time, and that time is over.",
        );
    }
    let pw = &site.site.password;
    if !pw.is_empty() {
        let secure = req
            .headers()
            .get("x-forwarded-proto")
            .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"https"));
        if !secure {
            // never ask for a password over plain http
            return say(
                StatusCode::FORBIDDEN,
                "Not ready yet",
                "This page has a password and opens only over HTTPS. Its certificate may still be on the way.",
            );
        }
        if !password_ok(req.headers(), pw) {
            let mut r = say(StatusCode::UNAUTHORIZED, "Password needed", "");
            r.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                header::HeaderValue::from_static("Basic realm=\"private page\", charset=\"UTF-8\""),
            );
            return r;
        }
    }
    if !matches!(*req.method(), Method::GET | Method::HEAD) {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let Ok(root) = Path::new(&site.target).canonicalize() else {
        return not_found();
    };
    let path = req.uri().path().to_string();
    let Some(mut file) = locate(&root, &path) else {
        return not_found();
    };
    if file.is_dir() {
        if !path.ends_with('/') {
            // only the last part, so the answer can never point at another host
            let last = path.rsplit('/').next().unwrap_or("");
            return (
                StatusCode::PERMANENT_REDIRECT,
                [(header::LOCATION, format!("./{last}/"))],
            )
                .into_response();
        }
        match locate(&root, &format!("{path}index.html")) {
            Some(i) if i.is_file() => file = i,
            _ => return listing(&file, file == root),
        }
    }
    let mut res = match ServeFile::new(&file).try_call(req).await {
        Ok(r) => r.map(Body::new),
        Err(_) => return not_found(),
    };
    res.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        header::HeaderValue::from_static("nosniff"),
    );
    if !pw.is_empty() {
        res.headers_mut().insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("private, no-cache"),
        );
    }
    res
}

/// Serve until the process ends. Returns only when the port cannot be used.
pub fn run(h: &Home, port: u16) -> Result<()> {
    let live = Arc::new(Live {
        home: h.clone(),
        seen: Mutex::new((None, Arc::new(vec![]))),
    });
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?
        .block_on(async {
            let l = tokio::net::TcpListener::bind(("127.0.0.1", port))
                .await
                .with_context(|| format!("port {port} for hosted sites"))?;
            axum::serve(l, Router::new().fallback(serve).with_state(live)).await?;
            Ok(())
        })
}
