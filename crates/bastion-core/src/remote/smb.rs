//! Windows shares, spoken directly: nothing has to be mounted or installed.

use super::{File, Remote, host_port};
use anyhow::{Context, Result, bail};
use smb2::{ErrorKind, SmbClient, Tree};
use std::{
    io::{Read, Write},
    path::Path,
    time::Duration,
};

fn plain(e: smb2::Error) -> anyhow::Error {
    match e.kind() {
        ErrorKind::AuthRequired | ErrorKind::GuestSessionRefused => {
            anyhow::anyhow!("wrong user name or password")
        }
        ErrorKind::AccessDenied => anyhow::anyhow!("this user may not do that there"),
        ErrorKind::DiskFull => anyhow::anyhow!("there is no room left on it"),
        _ => anyhow::anyhow!("{e}"),
    }
}

/// Log in and do something in the share. The path is that of the folder in it.
fn with<T>(
    r: &Remote,
    f: impl AsyncFnOnce(&mut SmbClient, Tree, String) -> Result<T>,
) -> Result<T> {
    let (host, port) = host_port(&r.at, 445)?;
    let (domain, user) = r.user.split_once('\\').unwrap_or(("", &r.user));
    let parts = r.parts();
    let share = parts.first().context("name the share")?.to_string();
    let folder = parts[1..].join("/");
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let mut c = SmbClient::connect(smb2::ClientConfig {
                addr: format!("{}:{port}", super::bracket(&host)),
                timeout: Duration::from_secs(30),
                username: user.into(),
                password: r.secret.clone(),
                domain: domain.into(),
                ..Default::default()
            })
            .await
            .map_err(|e| match e.kind() {
                ErrorKind::ConnectionLost | ErrorKind::TimedOut => {
                    anyhow::anyhow!("{host} does not answer on port {port}")
                }
                _ => plain(e),
            })?;
            let t = c.connect_share(&share).await.map_err(|e| {
                if e.kind() == ErrorKind::NotFound {
                    anyhow::anyhow!("there is no share '{share}'")
                } else {
                    plain(e)
                }
            })?;
            f(&mut c, t, folder).await
        })
}

fn join(folder: &str, name: &str) -> String {
    if folder.is_empty() {
        name.into()
    } else {
        format!("{folder}/{name}")
    }
}

pub fn make_folder(r: &Remote) -> Result<()> {
    with(r, async |c, t, folder| {
        let mut at = String::new();
        for p in folder.split('/').filter(|p| !p.is_empty()) {
            at = join(&at, p);
            match c.create_directory(&t, &at).await {
                Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(plain(e)),
                _ => {}
            }
        }
        Ok(())
    })
}

pub fn put(r: &Remote, file: &Path, part: &str, name: &str) -> Result<()> {
    let mut f = std::fs::File::open(file)?;
    with(r, async |c, t, folder| {
        let (part, name) = (join(&folder, part), join(&folder, name));
        let mut next = || {
            let mut b = vec![0; 1 << 18];
            match f.read(&mut b) {
                Ok(0) => None,
                Ok(n) => {
                    b.truncate(n);
                    Some(Ok(b))
                }
                Err(e) => Some(Err(e)),
            }
        };
        c.write_file_streamed(&t, &part, &mut next)
            .await
            .map_err(plain)?;
        // sent once more after a problem
        match c.delete_file(&t, &name).await {
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(plain(e)),
            _ => {}
        }
        c.rename(&t, &part, &name).await.map_err(plain)
    })
}

pub fn list(r: &Remote) -> Result<Vec<File>> {
    with(r, async |c, mut t, folder| {
        let v = c.list_directory(&mut t, &folder).await.map_err(plain)?;
        Ok(v.into_iter()
            .filter(|e| !e.is_directory)
            .map(|e| File {
                name: e.name,
                size: e.size,
            })
            .collect())
    })
}

pub fn get(r: &Remote, name: &str, to: &Path) -> Result<()> {
    let mut f = std::fs::File::create(to)?;
    with(r, async |c, t, folder| {
        let mut d = c.download(&t, &join(&folder, name)).await.map_err(plain)?;
        let (size, mut have) = (d.size(), 0);
        while let Some(b) = d.next_chunk().await {
            let b = b.map_err(plain)?;
            have += b.len() as u64;
            f.write_all(&b)?;
        }
        if have != size {
            bail!("only {have} of {size} bytes arrived");
        }
        Ok(())
    })
}

pub fn delete(r: &Remote, name: &str) -> Result<()> {
    with(r, async |c, t, folder| {
        c.delete_file(&t, &join(&folder, name)).await.map_err(plain)
    })
}
