//! Installing the daemons Bastion drives, following the Arch Linux packaging scheme:
//!
//! * `girust`      downloads the newest published release (pre-releases too, where the
//!   project is still in pre-release; see `Service::allow_prerelease`),
//! * `girust-git`  builds the current default branch from source.
//!
//! The same suffix works for every service: `rpxy`, `rpxy-git`, `rpxy-l4-git`, ...

use crate::{paths::Home, service::Service};
use anyhow::{Context, Result, bail};
use serde_json::Value;
use std::{
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// A prebuilt release published on GitHub.
    Release,
    /// Built from the repository's default branch on this machine.
    Git,
}

/// `"girust-git"` -> `(Girust, Git)`, `"rpxy"` -> `(Rpxy, Release)`.
pub fn parse(name: &str) -> Option<(Service, Source)> {
    let (base, src) = match name.strip_suffix("-git") {
        Some(b) => (b, Source::Git),
        None => (name, Source::Release),
    };
    Service::ALL
        .into_iter()
        .find(|s| s.id() == base)
        .map(|s| (s, src))
}

/// All names `bastion install` accepts, for help texts.
pub fn names() -> Vec<String> {
    Service::ALL
        .into_iter()
        .flat_map(|s| [s.id().to_string(), format!("{}-git", s.id())])
        .collect()
}

#[derive(Debug, PartialEq, Eq)]
pub struct Asset {
    pub tag: String,
    pub name: String,
    pub url: String,
    /// Checksum file published next to the archive (`<name>.sha256`), when there is one.
    pub sha_url: Option<String>,
}

fn arch_names(arch: &str) -> &'static [&'static str] {
    match arch {
        "x86_64" => &["x86_64", "amd64", "x64"],
        "aarch64" => &["aarch64", "arm64"],
        _ => &[],
    }
}

fn score(name: &str, arch: &str, id: &str) -> Option<i32> {
    let n = name.to_lowercase();
    if !(n.ends_with(".tar.gz") || n.ends_with(".tgz") || n.ends_with(".tar.xz")) {
        return None;
    }
    if !n.contains("linux") || !arch_names(arch).iter().any(|a| n.contains(a)) {
        return None;
    }
    let mut s = 0;
    if n.contains("musl") {
        s += 4; // static, runs on any distro
    }
    if n == format!("{id}-{arch}-unknown-linux-musl.tar.gz") {
        s += 8;
    }
    if n.starts_with(id) {
        s += 1;
    }
    Some(s)
}

/// Newest release (as GitHub lists them) that has a usable Linux build for `arch`.
pub fn pick_asset(releases: &Value, arch: &str, id: &str, prerelease_ok: bool) -> Option<Asset> {
    for r in releases.as_array()? {
        if r["draft"].as_bool() == Some(true) {
            continue;
        }
        if r["prerelease"].as_bool() == Some(true) && !prerelease_ok {
            continue;
        }
        let best = r["assets"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|a| {
                let name = a["name"].as_str()?;
                let url = a["browser_download_url"].as_str()?;
                Some((score(name, arch, id)?, name.to_string(), url.to_string()))
            })
            .max_by_key(|x| x.0);
        if let Some((_, name, url)) = best {
            let sha_name = format!("{name}.sha256");
            let sha_url = r["assets"].as_array().into_iter().flatten().find_map(|a| {
                (a["name"].as_str() == Some(&sha_name))
                    .then(|| a["browser_download_url"].as_str().map(String::from))
                    .flatten()
            });
            return Some(Asset {
                sha_url,
                tag: r["tag_name"].as_str().unwrap_or("?").to_string(),
                name,
                url,
            });
        }
    }
    None
}

/// Run a command without letting it draw over the dashboard; errors carry its stderr tail.
pub(crate) fn run(cmd: &mut Command, what: &str) -> Result<String> {
    let out = cmd
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("{what}: could not start (is it installed?)"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let lines: Vec<&str> = err.lines().collect();
        let tail = lines[lines.len().saturating_sub(8)..].join("\n");
        bail!("{what} failed:\n{tail}");
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn have(tool: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(tool).is_file()))
}

fn arch() -> Result<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Ok("x86_64"),
        "aarch64" => Ok("aarch64"),
        a => bail!("no prebuilt binaries for {a}; use the -git variant to build from source"),
    }
}

pub fn install(svc: Service, src: Source, h: &Home) -> Result<String> {
    h.ensure()?;
    match src {
        Source::Release => install_release(svc, h),
        Source::Git => install_git(svc, h),
    }
}

fn install_release(svc: Service, h: &Home) -> Result<String> {
    if svc == Service::Hickory {
        return dns_release(h);
    }
    let arch = arch()?;
    let url = format!(
        "https://api.github.com/repos/{}/releases?per_page=20",
        svc.repo()
    );
    let json = run(
        Command::new("curl").args(["-fsSL", "-H", "Accept: application/vnd.github+json", &url]),
        "asking GitHub for releases",
    )?;
    let releases: Value = serde_json::from_str(&json).context("GitHub sent unreadable JSON")?;
    let Some(asset) = pick_asset(&releases, arch, svc.id(), svc.allow_prerelease()) else {
        bail!(
            "{id} has no Linux {arch} release to download yet. Try `bastion install {id}-git` to build it from source.",
            id = svc.id()
        );
    };
    let work = h.root.join("build").join(format!("{}-dl", svc.id()));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work)?;
    let archive = work.join("archive");
    run(
        Command::new("curl")
            .args(["-fsSL", "--retry", "3", "-o"])
            .arg(&archive)
            .arg(&asset.url),
        "downloading the release",
    )?;
    let verified = match &asset.sha_url {
        Some(u) => {
            let text = run(
                Command::new("curl").args(["-fsSL", u]),
                "downloading the checksum",
            )?;
            let want = text.split_whitespace().next().unwrap_or("").to_lowercase();
            let got = sha256_hex(&archive)?;
            if want != got {
                bail!(
                    "checksum mismatch for {}: expected {want}, got {got}; not installing",
                    asset.name
                );
            }
            " · checksum ok"
        }
        None => " · no checksum published",
    };
    let unpack = work.join("out");
    std::fs::create_dir_all(&unpack)?;
    run(
        Command::new("tar")
            .arg("xf")
            .arg(&archive)
            .arg("-C")
            .arg(&unpack),
        "unpacking the release",
    )?;
    let Some(bin) = find_file(&unpack, svc.id()) else {
        bail!("{} does not contain a '{}' program", asset.name, svc.id());
    };
    place(&bin, h, svc)?;
    let _ = std::fs::remove_dir_all(&work);
    finish(svc, h, &format!("release {}{verified}", asset.tag))
}

/// In the note about where hickory-dns came from: this one speaks encrypted DNS.
pub(crate) const DNS_MARK: &str = "encrypted DNS";
const DNS_FEATURES: [&str; 3] = [
    "--no-default-features",
    "--features",
    "resolver,blocklist,tls-ring,https-ring,webpki-roots",
];

/// hickory publishes no programs, so Bastion's own releases carry one.
fn dns_release(h: &Home) -> Result<String> {
    let svc = Service::Hickory;
    let name = format!("hickory-dns-linux-{}", arch()?);
    let base = std::env::var("BASTION_DNS_FROM").unwrap_or_else(|_| {
        format!(
            "https://github.com/{}/releases/download/v{}",
            crate::selfupdate::REPO,
            crate::selfupdate::current()
        )
    });
    let get = |n: &str, to: &Path| {
        run(
            Command::new("curl")
                .args(["-fsSL", "--retry", "3", "-o"])
                .arg(to)
                .arg("--url")
                .arg(format!("{base}/{n}")),
            "downloading hickory-dns",
        )
    };
    let work = h.root.join("build").join("hickory-dl");
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work)?;
    let (bin, sums) = (work.join(&name), work.join("SHA256SUMS"));
    get(&name, &bin)?;
    get("SHA256SUMS", &sums)?;
    let want = crate::selfupdate::sum_for(&std::fs::read_to_string(&sums)?, &name)
        .context("no checksum was published for hickory-dns")?;
    if sha256_hex(&bin)? != want {
        bail!("checksum mismatch for {name}; not installing");
    }
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755))?;
    let v = run(Command::new(&bin).arg("--version"), "hickory-dns")?;
    place(&bin, h, svc)?;
    let _ = std::fs::remove_dir_all(&work);
    let v = v.split_whitespace().last().unwrap_or("?").to_string();
    finish(
        svc,
        h,
        &format!("release {v} with {DNS_MARK} · checksum ok"),
    )
}

fn install_git(svc: Service, h: &Home) -> Result<String> {
    if !have("cargo") {
        bail!("building from source needs a Rust toolchain (cargo) on this machine");
    }
    let url = format!("https://github.com/{}", svc.repo());
    if svc == Service::Girust {
        return build_girust(h, &url);
    }
    let rev = run(
        Command::new("git").args(["ls-remote", &url, "HEAD"]),
        "git ls-remote",
    )
    .ok()
    .and_then(|s| s.get(..7).map(String::from))
    .unwrap_or_default();
    let tmp = h.root.join("build").join(svc.id());
    run(
        Command::new("cargo")
            .args(["install", "--git", &url, "--locked", "--root"])
            .arg(&tmp)
            .args(
                (svc == Service::Hickory)
                    .then_some(DNS_FEATURES)
                    .into_iter()
                    .flatten(),
            )
            .arg(svc.package()),
        &format!("building {} from source", svc.id()),
    )?;
    place(&tmp.join("bin").join(svc.id()), h, svc)?;
    let _ = std::fs::remove_dir_all(&tmp);
    let with = if svc == Service::Hickory {
        format!(" with {DNS_MARK}")
    } else {
        String::new()
    };
    finish(svc, h, &format!("git {rev}{with} (built here)"))
}

/// girust embeds its web app, which needs Node to build: without it the server still works
/// (API only), and we say so.
fn build_girust(h: &Home, url: &str) -> Result<String> {
    let dir = h.root.join("src").join("girust");
    if dir.join(".git").is_dir() {
        run(
            Command::new("git")
                .arg("-C")
                .arg(&dir)
                .args(["fetch", "--depth", "1", "origin"]),
            "git fetch",
        )?;
        run(
            Command::new("git")
                .arg("-C")
                .arg(&dir)
                .args(["reset", "--hard", "FETCH_HEAD"]),
            "git reset",
        )?;
    } else {
        std::fs::create_dir_all(dir.parent().unwrap())?;
        run(
            Command::new("git")
                .args(["clone", "--depth", "1", url])
                .arg(&dir),
            "git clone",
        )?;
    }
    let mut note = String::new();
    let web = dir.join("web");
    if web.join("package.json").is_file() {
        if have("npm") {
            run(Command::new("npm").arg("ci").current_dir(&web), "npm ci")?;
            run(
                Command::new("npm").args(["run", "build"]).current_dir(&web),
                "npm run build",
            )?;
        } else {
            note = " (no npm found: built WITHOUT the web interface)".into();
        }
    }
    run(
        Command::new("cargo")
            .args(["build", "--release", "--locked"])
            .current_dir(&dir),
        "building girust from source",
    )?;
    place(&dir.join("target/release/girust"), h, Service::Girust)?;
    let rev = run(
        Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(["rev-parse", "--short", "HEAD"]),
        "git rev-parse",
    )
    .unwrap_or_default();
    finish(
        Service::Girust,
        h,
        &format!("git {} (built here){note}", rev.trim()),
    )
}

/// rpxy's archive holds `rpxy-x86_64-unknown-linux-musl`, others hold plain `girust`.
pub fn is_program(file: &str, id: &str) -> bool {
    file == id || (file.starts_with(&format!("{id}-")) && !file.contains('.'))
}

pub(crate) fn sha256_hex(p: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    let mut f = std::fs::File::open(p)?;
    let mut h = Sha256::new();
    std::io::copy(&mut f, &mut h)?;
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

pub(crate) fn find_file(dir: &Path, name: &str) -> Option<PathBuf> {
    for e in std::fs::read_dir(dir).ok()?.flatten() {
        let p = e.path();
        if p.is_dir() {
            if let Some(f) = find_file(&p, name) {
                return Some(f);
            }
        } else if is_program(&e.file_name().to_string_lossy(), name) {
            return Some(p);
        }
    }
    None
}

/// Copy into `bin/` through a temp name so a running copy is replaced, not overwritten.
fn place(from: &Path, h: &Home, svc: Service) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if !from.is_file() {
        bail!("build did not produce {}", from.display());
    }
    let dest = h.bin_dir().join(svc.id());
    let tmp = h.bin_dir().join(format!(".{}.new", svc.id()));
    std::fs::copy(from, &tmp)?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
    std::fs::rename(&tmp, &dest)?;
    Ok(())
}

fn finish(svc: Service, h: &Home, what: &str) -> Result<String> {
    std::fs::write(svc.version_path(h), what)?;
    Ok(format!(
        "installed {} · {what}{}",
        svc.id(),
        if matches!(svc.status(h), crate::service::Status::Running(_)) {
            " · restart it to use the new version"
        } else {
            ""
        }
    ))
}
