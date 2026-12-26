//! Copies of the backups on other devices. A backup travels as one file, `bastion-DATE-TIME.tar`, or
//! `.tar.age` when there is a password: the format of https://age-encryption.org, so that it can be
//! opened without Bastion (`age -d FILE | tar x`).
//!
//! Every way of getting there is the same five steps: make the folder, put a file, list, get, delete.
//! A file is sent under another name and gets its own once it is there in full.

use crate::{
    http::{enc, quote},
    install::run,
    paths::{Home, write_private},
};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    net::IpAddr,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

mod s3;
mod smb;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    #[default]
    Ssh,
    Smb,
    Webdav,
    S3,
    Ftp,
    Rclone,
}

impl Kind {
    pub const ALL: [Kind; 6] = [
        Self::Ssh,
        Self::Smb,
        Self::Webdav,
        Self::S3,
        Self::Ftp,
        Self::Rclone,
    ];
    pub fn title(self) -> &'static str {
        match self {
            Self::Ssh => "SSH (SFTP)",
            Self::Smb => "Windows share (SMB)",
            Self::Webdav => "WebDAV",
            Self::S3 => "S3 storage",
            Self::Ftp => "FTP with TLS",
            Self::Rclone => "rclone",
        }
    }
    /// What it is good for.
    pub fn about(self) -> &'static str {
        match self {
            Self::Ssh => "another Linux machine, a NAS, a storage box",
            Self::Smb => "a Windows PC, a NAS, a router with a USB drive",
            Self::Webdav => "Nextcloud, another Bastion's files, a NAS",
            Self::S3 => "Backblaze B2, Hetzner, Wasabi, MinIO, Garage, AWS",
            Self::Ftp => "old web hosting and NAS devices",
            Self::Rclone => "Google Drive, Dropbox and 70 others, set up with `rclone config`",
        }
    }
    pub fn parse(s: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|k| k.title() == s)
            .unwrap_or_default()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Remote {
    pub name: String,
    pub kind: Kind,
    /// `host`, `host:port`, an address with https, or rclone's `name:`
    pub at: String,
    /// where in it; SMB: `share/folder`, S3: `bucket/folder`
    pub folder: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub user: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub secret: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub region: String,
    /// accept a certificate nobody vouches for; only for devices at home
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub any_cert: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub off: bool,
}

/// A backup over there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct File {
    pub name: String,
    pub size: u64,
}

/// `bastion-20261226-030000.tar` or the same with `.age`: only such files are ever touched.
pub fn is_archive(n: &str) -> bool {
    let n = n.strip_suffix(".age").unwrap_or(n);
    let Some(d) = n
        .strip_prefix("bastion-")
        .and_then(|n| n.strip_suffix(".tar"))
    else {
        return false;
    };
    d.len() == 15
        && d.bytes().enumerate().all(|(i, b)| {
            if i == 8 {
                b == b'-'
            } else {
                b.is_ascii_digit()
            }
        })
}

pub fn hostname() -> String {
    let s = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    let s: String = s
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();
    if s.is_empty() { "server".into() } else { s }
}

/// `host`, `host:port`, `[::1]:port` → host and port.
pub fn host_port(s: &str, port: u16) -> Result<(String, u16)> {
    let fine = |h: &str| {
        !h.is_empty()
            && !h.starts_with('-')
            && h.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._:%".contains(&b))
    };
    let bad = || format!("'{s}' is not an address; it looks like 192.168.1.20 or nas.example.org");
    let (h, p) = if let Some(r) = s.strip_prefix('[') {
        let (h, r) = r.split_once(']').with_context(bad)?;
        (h, r.strip_prefix(':'))
    } else if s.matches(':').count() == 1 {
        let (h, p) = s.split_once(':').with_context(bad)?;
        (h, Some(p))
    } else {
        (s, None)
    };
    if !fine(h) {
        bail!("{}", bad());
    }
    let p = match p {
        Some(p) => p.parse().ok().filter(|p| *p != 0).with_context(bad)?,
        None => port,
    };
    Ok((h.into(), p))
}

fn bracket(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.into()
    }
}

/// On this machine or in the home network, as far as the name tells.
pub fn at_home(host: &str) -> bool {
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => {
            a.is_private() || a.is_loopback() || a.is_link_local() || {
                // VPNs like Tailscale and NetBird
                let o = a.octets();
                o[0] == 100 && (64..128).contains(&o[1])
            }
        }
        Ok(IpAddr::V6(a)) => {
            a.is_loopback() || (a.segments()[0] & 0xfe00) == 0xfc00 || a.is_unicast_link_local()
        }
        Err(_) => {
            !host.contains('.')
                || [".local", ".lan", ".home", ".internal", ".home.arpa"]
                    .iter()
                    .any(|e| host.ends_with(e))
        }
    }
}

/// Scheme, host and the rest of an address.
fn split_url(u: &str) -> Option<(&str, &str)> {
    let (s, r) = u.split_once("://")?;
    let h = r.split(['/', '?', '#']).next()?;
    let h = h.rsplit('@').next()?;
    let h = match h.strip_prefix('[') {
        Some(r) => r.split(']').next()?,
        None => h.split(':').next()?,
    };
    (!h.is_empty()).then_some((s, h))
}

impl Remote {
    pub fn validate(&self) -> Result<()> {
        if self.name.is_empty() || self.name.len() > 30 || self.name.chars().any(char::is_control) {
            bail!("give it a short name");
        }
        for s in [&self.at, &self.folder, &self.user, &self.secret] {
            if s.chars().any(char::is_control) {
                bail!("there is a strange character in one of the fields");
            }
        }
        let parts = self.parts();
        if self.folder.contains(['"', '\\', '*', '?'])
            || parts.iter().any(|p| *p == ".." || *p == ".")
        {
            bail!("the folder's name has a character that is not possible");
        }
        match self.kind {
            Kind::Ssh => {
                host_port(&self.at, 22)?;
                if self.user.is_empty() || self.user.starts_with('-') || self.user.contains(' ') {
                    bail!("say as which user to log in");
                }
            }
            Kind::Smb => {
                host_port(&self.at, 445)?;
                if parts.is_empty() {
                    bail!("name the share, e.g. Backups or Backups/bastion");
                }
            }
            Kind::Webdav | Kind::S3 => {
                let Some((s, h)) = split_url(&self.at) else {
                    bail!("the address begins with https://");
                };
                if s != "https" && !(s == "http" && at_home(h)) {
                    bail!("use https: with {s} everybody on the way can read your password");
                }
                if self.any_cert && !at_home(h) {
                    bail!("on the internet the certificate must be a valid one");
                }
                if self.kind == Kind::S3 && (parts.is_empty() || self.user.is_empty()) {
                    bail!("S3 needs a bucket and an access key");
                }
            }
            Kind::Ftp => {
                let (h, plain) = self.ftp_host()?;
                if (plain || self.any_cert) && !at_home(&h.0) {
                    bail!("on the internet FTP needs TLS with a valid certificate");
                }
            }
            Kind::Rclone => {
                if !self.at.ends_with(':') || self.at.starts_with('-') {
                    bail!("rclone's name of it, with a colon: gdrive:");
                }
            }
        }
        Ok(())
    }

    /// In a few words, for lists.
    pub fn place(&self) -> String {
        let f = self.folder.trim_matches('/');
        match self.kind {
            Kind::Ssh => format!("{}@{}:{}", self.user, self.at, self.folder),
            Kind::Smb => format!("//{}/{f}", self.at),
            Kind::Rclone => format!("{}{f}", self.at),
            Kind::Ftp if !self.at.contains("://") => format!("ftps://{}/{f}", self.at),
            _ => format!("{}/{f}", self.at.trim_end_matches('/')),
        }
    }

    fn parts(&self) -> Vec<&str> {
        self.folder.split('/').filter(|p| !p.is_empty()).collect()
    }

    // ------------------------------------------------------------ the five steps

    pub fn make_folder(&self, h: &Home) -> Result<()> {
        match self.kind {
            Kind::Ssh => {
                let mut b = String::new();
                let mut at = if self.folder.starts_with('/') {
                    "/".to_string()
                } else {
                    String::new()
                };
                for p in self.parts() {
                    at += p;
                    b += &format!("-mkdir \"{at}\"\n");
                    at.push('/');
                }
                b += &format!("cd \"{}\"\n", self.ssh_folder());
                self.sftp(h, &b).map(|_| ())
            }
            Kind::Smb => smb::make_folder(self),
            Kind::Webdav => {
                let mut u = self.at.trim_end_matches('/').to_string();
                for p in self.parts() {
                    u += &format!("/{}", enc(p));
                    // 405 = is there already; some say so with 409 or a redirect
                    let (s, _) = self.web(&format!(
                        "request = \"MKCOL\"\nurl = {}\n",
                        quote(&format!("{u}/"))
                    ))?;
                    if s == 401 || s == 403 {
                        says(s)?;
                    }
                }
                self.list(h).map(|_| ())
            }
            // these make folders by themselves
            Kind::S3 | Kind::Ftp => Ok(()),
            Kind::Rclone => self.rclone(&["mkdir", &self.rclone_at("")]).map(|_| ()),
        }
    }

    fn put(&self, h: &Home, file: &Path, name: &str) -> Result<()> {
        let part = format!("{name}.part");
        let local = file.display().to_string();
        match self.kind {
            Kind::Ssh => {
                if local.contains(['"', '\\']) {
                    bail!("the backup folder's name has a quotation mark in it");
                }
                self.sftp(
                    h,
                    &format!(
                        "cd \"{}\"\nput \"{local}\" \"{part}\"\nrename \"{part}\" \"{name}\"\n",
                        self.ssh_folder()
                    ),
                )
                .map(|_| ())
            }
            Kind::Smb => smb::put(self, file, &part, name),
            Kind::Webdav => {
                let (s, _) = self.web(&format!(
                    "upload-file = {}\nurl = {}\n",
                    quote(&local),
                    quote(&self.web_url(&part))
                ))?;
                says(s)?;
                let (s, _) = self.web(&format!(
                    "request = \"MOVE\"\nheader = {}\nheader = \"Overwrite: T\"\nurl = {}\n",
                    quote(&format!("Destination: {}", self.web_url(name))),
                    quote(&self.web_url(&part))
                ))?;
                says(s)
            }
            // there the file appears only when it is complete
            Kind::S3 => s3::put(self, file, name),
            Kind::Ftp => self
                .ftp(
                    &part,
                    &format!(
                        "upload-file = {}\nftp-create-dirs\nquote = {}\nquote = {}\n",
                        quote(&local),
                        quote(&format!("-RNFR {part}")),
                        quote(&format!("-RNTO {name}"))
                    ),
                )
                .map(|_| ()),
            Kind::Rclone => {
                self.rclone(&["copyto", &local, &self.rclone_at(&part)])?;
                self.rclone(&["moveto", &self.rclone_at(&part), &self.rclone_at(name)])
                    .map(|_| ())
            }
        }
    }

    /// Everything in the folder, whatever it is.
    fn all(&self, h: &Home) -> Result<Vec<File>> {
        Ok(match self.kind {
            Kind::Ssh => {
                long_list(&self.sftp(h, &format!("cd \"{}\"\nls -ln\n", self.ssh_folder()))?)
            }
            Kind::Smb => smb::list(self)?,
            Kind::Webdav => {
                let url = self.web_url("");
                let (s, xml) = self.web(&format!(
                    "request = \"PROPFIND\"\nheader = \"Depth: 1\"\nheader = \"Content-Type: application/xml\"\ndata = {}\nurl = {}\n",
                    quote("<?xml version=\"1.0\"?><propfind xmlns=\"DAV:\"><prop><resourcetype/><getcontentlength/></prop></propfind>"),
                    quote(&url)
                ))?;
                says(s)?;
                let path = url.splitn(4, '/').nth(3).unwrap_or("");
                crate::files::parse_list(&xml, &format!("/{path}"))
                    .into_iter()
                    .filter(|i| !i.dir)
                    .map(|i| File {
                        name: i.name,
                        size: i.size,
                    })
                    .collect()
            }
            Kind::S3 => s3::list(self)?,
            Kind::Ftp => match self.ftp("", "") {
                Ok(t) => long_list(&t),
                // the folder comes with the first file
                Err(e) if format!("{e:#}").contains("(9)") => vec![],
                Err(e) => return Err(e),
            },
            Kind::Rclone => {
                let t = self.rclone(&["lsjson", "--files-only", &self.rclone_at("")])?;
                let v: Vec<serde_json::Value> =
                    serde_json::from_str(&t).context("rclone sent an unreadable list")?;
                v.iter()
                    .filter_map(|x| {
                        Some(File {
                            name: x["Name"].as_str()?.into(),
                            size: x["Size"].as_u64().unwrap_or(0),
                        })
                    })
                    .collect()
            }
        })
    }

    /// The backups there, newest first.
    pub fn list(&self, h: &Home) -> Result<Vec<File>> {
        let mut v = self.all(h)?;
        v.retain(|f| is_archive(&f.name));
        v.sort_by(|a, b| b.name.cmp(&a.name));
        Ok(v)
    }

    pub fn get(&self, h: &Home, name: &str, to: &Path) -> Result<()> {
        let local = to.display().to_string();
        match self.kind {
            Kind::Ssh => self
                .sftp(
                    h,
                    &format!("cd \"{}\"\nget \"{name}\" \"{local}\"\n", self.ssh_folder()),
                )
                .map(|_| ()),
            Kind::Smb => smb::get(self, name, to),
            Kind::Webdav => {
                let (s, _) = self.web(&format!(
                    "output = {}\nurl = {}\n",
                    quote(&local),
                    quote(&self.web_url(name))
                ))?;
                says(s)
            }
            Kind::S3 => s3::get(self, name, to),
            Kind::Ftp => self
                .ftp(name, &format!("output = {}\n", quote(&local)))
                .map(|_| ()),
            Kind::Rclone => self
                .rclone(&["copyto", &self.rclone_at(name), &local])
                .map(|_| ()),
        }
    }

    fn delete(&self, h: &Home, name: &str) -> Result<()> {
        match self.kind {
            Kind::Ssh => self
                .sftp(h, &format!("cd \"{}\"\nrm \"{name}\"\n", self.ssh_folder()))
                .map(|_| ()),
            Kind::Smb => smb::delete(self, name),
            Kind::Webdav => {
                let (s, _) = self.web(&format!(
                    "request = \"DELETE\"\nurl = {}\n",
                    quote(&self.web_url(name))
                ))?;
                says(s)
            }
            Kind::S3 => s3::delete(self, name),
            // after listing the folder we are in it
            Kind::Ftp => self
                .ftp(
                    "",
                    &format!("quote = {}\n", quote(&format!("-DELE {name}"))),
                )
                .map(|_| ()),
            Kind::Rclone => self
                .rclone(&["deletefile", &self.rclone_at(name)])
                .map(|_| ()),
        }
    }

    // ------------------------------------------------------------ what is made of them

    /// Send a file, see that all of it arrived, and then delete the oldest ones. `keep` = 0 deletes
    /// nothing.
    pub fn send(&self, h: &Home, file: &Path, name: &str, keep: usize) -> Result<()> {
        if !is_archive(name) {
            bail!("'{name}' is not a backup");
        }
        let size = std::fs::metadata(file)?.len();
        self.make_folder(h)?;
        self.put(h, file, name)?;
        let all = self.all(h)?;
        match all.iter().find(|f| f.name == name) {
            Some(f) if f.size == size => {}
            Some(f) => bail!("only {} of {size} bytes arrived", f.size),
            None => bail!("it was sent, but is not there"),
        }
        // left by a transfer that was cut short
        for f in &all {
            if f.name.strip_suffix(".part").is_some_and(is_archive) {
                let _ = self.delete(h, &f.name);
            }
        }
        if keep > 0 {
            let mut old: Vec<&str> = all
                .iter()
                .map(|f| f.name.as_str())
                .filter(|n| is_archive(n))
                .collect();
            old.sort_unstable_by(|a, b| b.cmp(a));
            for n in old.into_iter().skip(keep) {
                self.delete(h, n)?;
            }
        }
        Ok(())
    }

    /// First contact: log in, make the folder, see that a file can be written and deleted.
    /// With SSH a password is only needed this once.
    pub fn connect(&mut self, h: &Home) -> Result<String> {
        self.validate()?;
        let mut said = String::new();
        if self.kind == Kind::Ssh {
            said = self.ssh_key(h)?;
        }
        self.make_folder(h)?;
        let name = "bastion-00000000-000000.tar";
        let tmp = h
            .run_dir()
            .join(format!("remote-test-{}", std::process::id()));
        std::fs::write(&tmp, "Bastion was here\n")?;
        let r = (|| {
            self.put(h, &tmp, name)?;
            if !self.all(h)?.iter().any(|f| f.name == name && f.size == 17) {
                bail!("a file was written there but cannot be seen");
            }
            self.delete(h, name)
                .context("files cannot be deleted there")
        })();
        let _ = std::fs::remove_file(&tmp);
        r?;
        Ok(format!("{} works{said}", self.name))
    }

    // ------------------------------------------------------------ SSH

    fn ssh_folder(&self) -> &str {
        if self.folder.is_empty() {
            "."
        } else {
            &self.folder
        }
    }

    fn ssh_command(&self, h: &Home, program: &str, password: bool) -> Result<Command> {
        let (host, port) = host_port(&self.at, 22)?;
        let known = ssh_dir(h).join("known_hosts");
        let mut c = Command::new(program);
        // nothing from the user's own ssh settings, which are made for other things
        c.args(["-F", "/dev/null", "-q"])
            .args(["-o", "LogLevel=ERROR"])
            .arg("-o")
            .arg(format!("UserKnownHostsFile=\"{}\"", known.display()))
            // remembered the first time; another key later is refused
            .args(["-o", "StrictHostKeyChecking=accept-new"])
            .args(["-o", "ConnectTimeout=15"])
            .args(["-o", "ServerAliveInterval=15"])
            .args(["-o", "ServerAliveCountMax=4"])
            .args(["-o", "IdentitiesOnly=yes"])
            .arg("-o")
            .arg(format!("IdentityFile=\"{}\"", key_file(h).display()))
            .arg("-o")
            .arg(format!("Port={port}"))
            .arg("-o")
            .arg(format!("User={}", self.user));
        if password && !self.secret.is_empty() {
            let ask = ssh_dir(h).join("askpass");
            write_private(
                &ask,
                "#!/bin/sh\nprintf '%s\\n' \"$BASTION_SSH_PASSWORD\"\n",
            )?;
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&ask, std::fs::Permissions::from_mode(0o700))?;
            c.args(["-o", "BatchMode=no", "-o", "NumberOfPasswordPrompts=1"])
                .env("SSH_ASKPASS", ask)
                .env("SSH_ASKPASS_REQUIRE", "force")
                .env("DISPLAY", ":0")
                .env("BASTION_SSH_PASSWORD", &self.secret);
        } else {
            c.args(["-o", "BatchMode=yes"]);
        }
        if program == "sftp" {
            c.args(["-b", "-"]);
        }
        c.arg("--").arg(bracket(&host));
        Ok(c)
    }

    fn sftp(&self, h: &Home, batch: &str) -> Result<String> {
        make_key(h)?;
        let c = self.ssh_command(h, "sftp", true)?;
        talk(c, batch).map_err(|e| self.ssh_error(e))
    }

    fn ssh_error(&self, e: anyhow::Error) -> anyhow::Error {
        let t = format!("{e:#}");
        if t.contains("REMOTE HOST IDENTIFICATION HAS CHANGED")
            || t.contains("Host key verification failed")
        {
            anyhow::anyhow!(
                "{} shows another identity than the first time. If it was set up anew, press k on it; otherwise somebody may be in between",
                self.at
            )
        } else if t.contains("Permission denied (") || t == "Connection closed" {
            anyhow::anyhow!("{} does not let {} in", self.at, self.user)
        } else {
            e
        }
    }

    /// Get in with our own key; when that does not work yet, use the password to put it there.
    fn ssh_key(&mut self, h: &Home) -> Result<String> {
        let line = key_line(h)?;
        let by_key = |r: &Self| {
            talk(r.ssh_command(h, "sftp", false)?, "pwd\n")
                .map(|_| ())
                .map_err(|e| r.ssh_error(e))
        };
        if let Err(e) = by_key(self) {
            if self.secret.is_empty() {
                return Err(e.context(
                    "give the password this once, or add Bastion's key there yourself (k shows it)",
                ));
            }
            // the key may do nothing but move files
            let mut c = self.ssh_command(h, "ssh", true)?;
            c.arg("umask 077; mkdir -p ~/.ssh && f=~/.ssh/authorized_keys && touch $f && { [ -z \"$(tail -c1 $f)\" ] || echo >> $f; } && cat >> $f");
            let put = talk(c, &format!("{line}\n"));
            if by_key(self).is_err() {
                // no shell there, as with many storage boxes: the password has to do
                self.sftp(h, "pwd\n").map_err(|e| match put {
                    Err(p) if format!("{p:#}").contains("ermission denied") => self.ssh_error(p),
                    _ => e,
                })?;
                return Ok(", with the password".into());
            }
        }
        self.secret.clear();
        Ok(", with Bastion's own key; the password was not kept".into())
    }

    /// Forget the identity a server showed the first time.
    pub fn forget_identity(&self, h: &Home) -> Result<()> {
        let (host, port) = host_port(&self.at, 22)?;
        let name = if port == 22 {
            host
        } else {
            format!("[{host}]:{port}")
        };
        let f = ssh_dir(h).join("known_hosts");
        if f.exists() {
            run(
                Command::new("ssh-keygen")
                    .arg("-q")
                    .arg("-f")
                    .arg(&f)
                    .arg("-R")
                    .arg(name),
                "ssh-keygen",
            )?;
        }
        Ok(())
    }

    // ------------------------------------------------------------ through curl

    fn web_url(&self, name: &str) -> String {
        let mut u = self.at.trim_end_matches('/').to_string();
        for p in self.parts() {
            u += &format!("/{}", enc(p));
        }
        format!("{u}/{}", enc(name))
    }

    fn curl_common(&self) -> String {
        let mut c = String::from(CURL);
        if !self.user.is_empty() || !self.secret.is_empty() {
            c += &format!(
                "user = {}\n",
                quote(&format!("{}:{}", self.user, self.secret))
            );
        }
        if self.any_cert {
            c += "insecure\n";
        }
        c
    }

    fn web(&self, config: &str) -> Result<(u16, String)> {
        curl(&format!("{}{config}", self.curl_common()))
    }

    fn ftp_host(&self) -> Result<((String, u16), bool)> {
        let (a, plain) = match self.at.strip_prefix("ftp://") {
            Some(a) => (a, true),
            None => (self.at.trim_start_matches("ftps://"), false),
        };
        Ok((host_port(a.trim_end_matches('/'), 21)?, plain))
    }

    fn ftp(&self, name: &str, config: &str) -> Result<String> {
        let ((host, port), plain) = self.ftp_host()?;
        let mut u = format!("ftp://{}:{port}/", bracket(&host));
        if self.folder.starts_with('/') {
            u += "%2F";
        }
        for p in self.parts() {
            u += &format!("{}/", enc(p));
        }
        u += &enc(name);
        let tls = if plain { "" } else { "ssl-reqd\n" };
        curl(&format!(
            "{}{tls}url = {}\n{config}",
            self.curl_common(),
            quote(&u)
        ))
        .map(|r| r.1)
        .map_err(|e| {
            if format!("{e:#}").contains("(67)") {
                anyhow::anyhow!("wrong user name or password")
            } else {
                e
            }
        })
    }

    // ------------------------------------------------------------ rclone

    fn rclone_at(&self, name: &str) -> String {
        let f = self.folder.trim_end_matches('/');
        match (f, name) {
            ("", n) => format!("{}{n}", self.at),
            (f, "") => format!("{}{f}", self.at),
            (f, n) => format!("{}{f}/{n}", self.at),
        }
    }

    fn rclone(&self, args: &[&str]) -> Result<String> {
        run(
            Command::new("rclone")
                .args([
                    "--contimeout",
                    "20s",
                    "--retries",
                    "2",
                    "--ask-password=false",
                ])
                .args(args),
            "rclone",
        )
        .map_err(|e| {
            if format!("{e:#}").contains("could not start") {
                anyhow::anyhow!("rclone is not installed; it is only needed for this kind")
            } else {
                e
            }
        })
    }
}

/// Gives up when nothing moves for two minutes, not after a fixed time.
pub(super) const CURL: &str = "silent\nshow-error\ngloboff\nconnect-timeout = 20\nspeed-limit = 1\nspeed-time = 120\nwrite-out = \"\\n%{http_code}\"\n";

/// With its settings on standard input, where nobody else can read the passwords.
pub(super) fn curl(config: &str) -> Result<(u16, String)> {
    let mut c = Command::new("curl");
    c.args(["-q", "--noproxy", "*", "--config", "-"]);
    let out = talk(c, config)?;
    let (body, code) = out.rsplit_once('\n').unwrap_or(("", &out));
    Ok((code.trim().parse().unwrap_or(0), body.into()))
}

/// Run something that is told what to do on its standard input.
fn talk(mut c: Command, input: &str) -> Result<String> {
    use std::os::unix::process::CommandExt;
    let name = c.get_program().to_string_lossy().into_owned();
    let mut child = c
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // no terminal to ask for passwords on
        .process_group(0)
        .spawn()
        .with_context(|| format!("{name} is not installed"))?;
    let mut i = child.stdin.take().context("no input")?;
    let text = input.to_string();
    let w = std::thread::spawn(move || i.write_all(text.as_bytes()));
    let o = child.wait_with_output()?;
    let _ = w.join();
    if !o.status.success() {
        let e = String::from_utf8_lossy(&o.stderr);
        let l: Vec<&str> = e.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
        bail!(
            "{}",
            if l.is_empty() {
                format!("{name}: {}", o.status)
            } else {
                l[l.len().saturating_sub(3)..].join(" ")
            }
        );
    }
    Ok(String::from_utf8_lossy(&o.stdout).into_owned())
}

fn says(status: u16) -> Result<()> {
    bail!(
        "{}",
        match status {
            200..=299 => return Ok(()),
            300..=399 => "the address leads somewhere else; use the final one".to_string(),
            401 => "wrong user name or password".into(),
            403 => "the server does not allow it".into(),
            404 => "there is nothing at this address".into(),
            405 => "this is not a WebDAV address".into(),
            413 => "the server does not take files this large".into(),
            507 => "there is no room left on it".into(),
            s => format!("the server answered HTTP {s}"),
        }
    )
}

/// `ls -l` as SFTP and FTP servers print it, also the way Windows does. Only names without spaces,
/// like ours, come out whole.
fn long_list(t: &str) -> Vec<File> {
    t.lines()
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            let size = if l.starts_with('-') {
                w.get(4)?
            } else if l.starts_with(|c: char| c.is_ascii_digit()) {
                w.get(2)?
            } else {
                return None;
            };
            Some(File {
                name: w.last()?.to_string(),
                size: size.parse().ok()?,
            })
        })
        .collect()
}

// ---------------------------------------------------------------- our key

fn ssh_dir(h: &Home) -> PathBuf {
    h.root.join("ssh")
}
fn key_file(h: &Home) -> PathBuf {
    ssh_dir(h).join("id_ed25519")
}

fn make_key(h: &Home) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let f = key_file(h);
    if f.is_file() {
        return Ok(());
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(ssh_dir(h))?;
    run(
        Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C"])
            .arg(format!("bastion@{}", hostname()))
            .arg("-f")
            .arg(&f),
        "ssh-keygen",
    )
    .map(|_| ())
}

/// For the other machine's `~/.ssh/authorized_keys`: lets Bastion move files and nothing else.
pub fn key_line(h: &Home) -> Result<String> {
    make_key(h)?;
    let p = std::fs::read_to_string(key_file(h).with_extension("pub"))?;
    Ok(format!("restrict,command=\"internal-sftp\" {}", p.trim()))
}

// ---------------------------------------------------------------- one file of a backup

/// Letters that cannot be mistaken for each other; 125 bits.
pub fn new_password() -> Result<String> {
    const L: &[u8; 32] = b"abcdefghijkmnpqrstuvwxyz23456789";
    let mut b = [0u8; 25];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut b)?;
    let c: Vec<char> = b.iter().map(|b| L[(b & 31) as usize] as char).collect();
    Ok(c.chunks(5)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("-"))
}

/// 32 MB of memory to open one: fine on a small machine.
const WORK: u8 = 15;

/// Pack a backup's folder into `out`.
pub fn seal(folder: &Path, out: &Path, password: &str) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(out)?;
    let mut f = std::io::BufWriter::with_capacity(1 << 17, f);
    let mut tar = Command::new("tar")
        .arg("-cf")
        .arg("-")
        .arg("-C")
        .arg(folder.parent().context("no folder")?)
        .arg("--")
        .arg(folder.file_name().context("no folder")?)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("running tar")?;
    let mut from = tar.stdout.take().context("no output")?;
    if password.is_empty() {
        std::io::copy(&mut from, &mut f)?;
    } else {
        let mut r = age::scrypt::Recipient::new(password.to_string().into());
        r.set_work_factor(WORK);
        let e = age::Encryptor::with_recipients(std::iter::once(&r as _))
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let mut w = e.wrap_output(&mut f)?;
        std::io::copy(&mut from, &mut w)?;
        w.finish()?;
    }
    f.flush()?;
    f.get_ref().sync_all()?;
    if !tar.wait()?.success() {
        bail!("tar could not read the backup");
    }
    Ok(())
}

/// The other way round: `file` becomes the folder `name` in `to`.
pub fn unseal(file: &Path, name: &str, to: &Path, password: &str) -> Result<PathBuf> {
    let work = to.join(format!("{name}.part"));
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work)?;
    let r = (|| {
        let f = std::io::BufReader::with_capacity(1 << 17, std::fs::File::open(file)?);
        let mut from: Box<dyn Read> = if file.extension().is_some_and(|e| e == "age") {
            if password.is_empty() {
                bail!("it is encrypted: put its password in the settings (p)");
            }
            let mut id = age::scrypt::Identity::new(password.to_string().into());
            id.set_max_work_factor(20);
            let d = age::Decryptor::new(f).map_err(|e| anyhow::anyhow!("{e}"))?;
            Box::new(
                d.decrypt(std::iter::once(&id as _))
                    .map_err(|_| anyhow::anyhow!("it was encrypted with another password"))?,
            )
        } else {
            Box::new(f)
        };
        let mut tar = Command::new("tar")
            .args(["-xf", "-", "--no-same-owner", "-C"])
            .arg(&work)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .context("running tar")?;
        let mut i = tar.stdin.take().context("no input")?;
        let copied = std::io::copy(&mut from, &mut i);
        drop(i);
        let ok = tar.wait()?.success();
        // a file that was tampered with or cut short ends here
        copied.context("the file is damaged")?;
        let inner = work.join(name);
        if !ok || !inner.join("backup.json").is_file() {
            bail!("the file is damaged or not a backup");
        }
        let at = to.join(name);
        std::fs::rename(inner, &at)?;
        Ok(at)
    })();
    let _ = std::fs::remove_dir_all(&work);
    r
}

#[cfg(test)]
mod tests;
