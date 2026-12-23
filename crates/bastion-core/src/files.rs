//! The "Files" goal: the files of the accounts on the Mail & Cloud server, over WebDAV on loopback,
//! with Bastion's administrator account.

use crate::{http, stalwart::StalwartConfig};
use anyhow::{Context, Result, bail};
use percent_encoding::percent_decode_str;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub name: String,
    pub dir: bool,
    pub size: u64,
    /// as the server says it: `Wed, 23 Dec 2026 19:31:43 GMT`
    pub modified: String,
}

/// A folder of one account. `path` holds the folder names from the top.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Place {
    pub account: String,
    pub path: Vec<String>,
}

impl Place {
    pub fn show(&self) -> String {
        format!("{} / {}", self.account, self.path.join(" / "))
    }
    pub fn child(&self, name: &str) -> Self {
        let mut p = self.clone();
        p.path.push(name.into());
        p
    }
    fn url(&self, c: &StalwartConfig, name: Option<&str>) -> String {
        let mut u = format!(
            "http://127.0.0.1:{}/dav/file/{}",
            c.port,
            http::enc(&self.account)
        );
        for p in self.path.iter().map(String::as_str).chain(name) {
            u.push('/');
            u.push_str(&http::enc(p));
        }
        u
    }
}

/// A name that is one step in a path and nothing else.
pub fn check_name(n: &str) -> Result<()> {
    if n.is_empty() || n == "." || n == ".." || n.contains('/') || n.chars().any(char::is_control) {
        bail!("'{}' cannot be a name", n.escape_debug());
    }
    Ok(())
}

fn says(status: u16) -> Result<()> {
    bail!(
        "{}",
        match status {
            200..=299 => return Ok(()),
            401 | 403 => "the server does not allow it".to_string(),
            404 => "it is not there any more".into(),
            409 => "the folder it should go to does not exist".into(),
            412 => "something with that name is there already".into(),
            413 => "the file is larger than the server accepts (l shows the limit)".into(),
            423 => "it is locked, because an app is using it".into(),
            507 => "the account's space is used up".into(),
            s => format!("the server answered HTTP {s}"),
        }
    )
}

fn ask(
    c: &StalwartConfig,
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
    config: &str,
) -> Result<http::Resp> {
    if !c.ready() {
        bail!("Mail & Cloud is not set up");
    }
    let auth = c.basic();
    let mut h = vec![("Authorization", auth.as_str())];
    h.extend(headers);
    http::request_with(method, url, &h, body, config).context("Stalwart does not answer")
}

fn call(c: &StalwartConfig, method: &str, url: &str, headers: &[(&str, &str)]) -> Result<()> {
    says(ask(c, method, url, headers, None, "")?.status)
}

/// What a PROPFIND answer lists, without the folder itself. Folders first.
pub fn parse_list(xml: &str, folder: &str) -> Vec<Item> {
    use crate::router::{element, elements};
    let plain = |s: &str| {
        percent_decode_str(s)
            .decode_utf8_lossy()
            .trim_end_matches('/')
            .to_string()
    };
    let here = plain(folder);
    let mut v: Vec<Item> = elements(xml, "response")
        .into_iter()
        .filter_map(|r| {
            let href = element(r, "href")?;
            // cut the name out before decoding: it may contain an encoded slash
            let name = href.trim_end_matches('/').rsplit('/').next()?.to_string();
            let name = percent_decode_str(&name).decode_utf8().ok()?.into_owned();
            if plain(&href) == here || check_name(&name).is_err() {
                return None;
            }
            Some(Item {
                dir: elements(r, "resourcetype")
                    .iter()
                    .any(|t| t.contains("collection")),
                size: element(r, "getcontentlength")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0),
                modified: element(r, "getlastmodified").unwrap_or_default(),
                name,
            })
        })
        .collect();
    v.sort_by_key(|i| (!i.dir, i.name.to_lowercase()));
    v
}

pub fn list(c: &StalwartConfig, at: &Place) -> Result<Vec<Item>> {
    let url = format!("{}/", at.url(c, None));
    let r = ask(
        c,
        "PROPFIND",
        &url,
        &[("Depth", "1"), ("Content-Type", "application/xml")],
        Some(
            "<?xml version=\"1.0\"?><propfind xmlns=\"DAV:\"><prop><resourcetype/><getcontentlength/><getlastmodified/></prop></propfind>",
        ),
        "",
    )?;
    says(r.status)?;
    let path = url.splitn(4, '/').nth(3).unwrap_or("");
    Ok(parse_list(&r.body, &format!("/{path}")))
}

pub fn new_folder(c: &StalwartConfig, at: &Place, name: &str) -> Result<()> {
    check_name(name)?;
    match call(c, "MKCOL", &format!("{}/", at.url(c, Some(name))), &[]) {
        Err(_) if list(c, at)?.iter().any(|i| i.name == name) => {
            bail!("something with that name is there already")
        }
        r => r,
    }
}

pub fn delete(c: &StalwartConfig, at: &Place, name: &str) -> Result<()> {
    check_name(name)?;
    call(c, "DELETE", &at.url(c, Some(name)), &[])
}

/// Rename, or move to another folder of the same account: `Papers/2026/letter.txt` counts from the
/// top, a plain name stays in the folder. Never replaces anything.
pub fn rename(c: &StalwartConfig, at: &Place, name: &str, to: &str) -> Result<()> {
    check_name(name)?;
    let to = to.trim().trim_end_matches('/');
    let dest = if to.contains('/') {
        let mut path: Vec<String> = to
            .trim_start_matches('/')
            .split('/')
            .map(|s| s.trim().to_string())
            .collect();
        for p in &path {
            check_name(p)?;
        }
        let last = path.pop().unwrap_or_default();
        Place { path, ..at.clone() }.url(c, Some(&last))
    } else {
        check_name(to)?;
        at.url(c, Some(to))
    };
    call(
        c,
        "MOVE",
        &at.url(c, Some(name)),
        &[("Destination", &dest), ("Overwrite", "F")],
    )
}

/// `photo.jpg`, or `photo (2).jpg` when that is taken.
pub fn free_name(name: &str, taken: impl Fn(&str) -> bool) -> String {
    if !taken(name) {
        return name.into();
    }
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s, format!(".{e}")),
        _ => (name, String::new()),
    };
    (2..)
        .map(|n| format!("{stem} ({n}){ext}"))
        .find(|n| !taken(n))
        .unwrap_or_default()
}

/// How it went, for files that come in numbers.
#[derive(Clone, Debug, Default)]
pub struct Tally {
    pub files: usize,
    pub bytes: u64,
    pub failed: Vec<String>,
}

impl Tally {
    pub fn say(&self, what: &str) -> Result<String> {
        let ok = format!(
            "{what}: {} file{} ({})",
            self.files,
            if self.files == 1 { "" } else { "s" },
            crate::netinfo::human_bytes(self.bytes)
        );
        match self.failed.as_slice() {
            [] => Ok(ok),
            [one] => bail!("{ok}, but not {one}"),
            [one, more @ ..] => bail!("{ok}, but not {one}, and {} more", more.len()),
        }
    }
}

/// Copy a file or folder of this machine into the account. An existing name is kept, the new one
/// gets a number.
pub fn upload(c: &StalwartConfig, at: &Place, from: &Path) -> Result<Tally> {
    let from = from
        .canonicalize()
        .with_context(|| format!("cannot open {}", from.display()))?;
    let have = list(c, at)?;
    let name = from
        .file_name()
        .and_then(|n| n.to_str())
        .context("that has no usable name")?;
    let name = free_name(name, |n| {
        have.iter().any(|i| i.name.eq_ignore_ascii_case(n))
    });
    let mut t = Tally::default();
    put(c, at, &from, &name, &mut t)?;
    Ok(t)
}

fn put(c: &StalwartConfig, at: &Place, from: &Path, name: &str, t: &mut Tally) -> Result<()> {
    let m = std::fs::symlink_metadata(from)?;
    if m.is_dir() {
        new_folder(c, at, name)?;
        let inside = at.child(name);
        let mut v: Vec<_> = std::fs::read_dir(from)?.flatten().collect();
        v.sort_by_key(|e| e.file_name());
        for e in v {
            let shown = e.path().display().to_string();
            let r = match e.file_name().to_str() {
                Some(n) => put(c, &inside, &e.path(), n, t),
                None => Err(anyhow::anyhow!("unreadable name")),
            };
            // one bad file must not end the whole copy
            if let Err(e) = r {
                t.failed.push(format!("{shown}: {e:#}"));
            }
        }
        return Ok(());
    }
    // links could lead anywhere, and pipes never end
    if !m.is_file() {
        bail!("not an ordinary file");
    }
    // the server would only say so after everything was sent
    if m.len() > c.max_file() {
        return says(413);
    }
    std::fs::File::open(from).context("cannot read it")?;
    let r = ask(
        c,
        "PUT",
        &at.url(c, Some(name)),
        &[("Expect", ""), ("Content-Type", "application/octet-stream")],
        None,
        &format!(
            "max-time = 0\nupload-file = {}\n",
            http::quote(&from.to_string_lossy())
        ),
    )?;
    says(r.status)?;
    t.files += 1;
    t.bytes += m.len();
    Ok(())
}

/// Copy a file or folder out of the account into a folder of this machine. Replaces nothing.
pub fn download(c: &StalwartConfig, at: &Place, item: &Item, to: &Path) -> Result<Tally> {
    if !to.is_dir() {
        bail!("{} is not a folder", to.display());
    }
    let mut t = Tally::default();
    get(c, at, item, to, &mut t)?;
    Ok(t)
}

fn get(c: &StalwartConfig, at: &Place, item: &Item, to: &Path, t: &mut Tally) -> Result<()> {
    check_name(&item.name)?;
    let dest = to.join(free_name(&item.name, |n| {
        std::fs::symlink_metadata(to.join(n)).is_ok()
    }));
    if item.dir {
        std::fs::create_dir(&dest)?;
        let inside = at.child(&item.name);
        for i in list(c, &inside)? {
            if let Err(e) = get(c, &inside, &i, &dest, t) {
                t.failed.push(format!("{}: {e:#}", i.name));
            }
        }
        return Ok(());
    }
    // a private one first, so that a broken transfer never looks complete
    let tmp = to.join(format!(".{}.bastion-part", std::process::id()));
    let r = ask(
        c,
        "GET",
        &at.url(c, Some(&item.name)),
        &[],
        None,
        &format!(
            "max-time = 0\nfail\noutput = {}\n",
            http::quote(&tmp.to_string_lossy())
        ),
    );
    let done = r.and_then(|_| {
        let n = std::fs::metadata(&tmp)?.len();
        if n != item.size {
            bail!("only {n} of {} bytes arrived", item.size);
        }
        Ok(std::fs::rename(&tmp, &dest)?)
    });
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    done?;
    t.files += 1;
    t.bytes += item.size;
    Ok(())
}

/// A path as typed, `~` meaning the home folder.
pub fn local_path(typed: &str) -> Result<PathBuf> {
    let t = typed.trim();
    let home = || {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .context("no home folder")
    };
    let p = if t == "~" {
        home()?
    } else if let Some(rest) = t.strip_prefix("~/") {
        home()?.join(rest)
    } else {
        PathBuf::from(t)
    };
    if !p.is_absolute() {
        bail!("type a full path, e.g. /home/me/photo.jpg or ~/photo.jpg");
    }
    Ok(p)
}
