use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

/// Where Bastion keeps everything. Override with `BASTION_HOME` or `--home`.
#[derive(Clone, Debug)]
pub struct Home {
    pub root: PathBuf,
}

impl Home {
    pub fn discover(explicit: Option<&Path>) -> Self {
        let root = explicit
            .map(Path::to_path_buf)
            .or_else(|| std::env::var_os("BASTION_HOME").map(PathBuf::from))
            .or_else(crate::account::home)
            .unwrap_or_else(|| {
                let base = std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("."));
                base.join(".bastion")
            });
        // absolute, because daemons we start may run from another directory
        let root = std::path::absolute(&root).unwrap_or(root);
        Home { root }
    }

    pub fn config_file(&self) -> PathBuf {
        self.root.join("bastion.toml")
    }
    pub fn bin_dir(&self) -> PathBuf {
        self.root.join("bin")
    }
    pub fn run_dir(&self) -> PathBuf {
        self.root.join("run")
    }
    pub fn log_dir(&self) -> PathBuf {
        self.root.join("logs")
    }
    pub fn acme_dir(&self) -> PathBuf {
        self.root.join("acme")
    }
    pub fn zone_dir(&self) -> PathBuf {
        self.root.join("zones")
    }
    pub fn wg_dir(&self) -> PathBuf {
        self.root.join("wireguard")
    }

    pub fn ensure(&self) -> Result<()> {
        for d in [
            &self.root,
            &self.bin_dir(),
            &self.run_dir(),
            &self.log_dir(),
            &self.acme_dir(),
            &self.wg_dir(),
            &self.zone_dir(),
        ] {
            std::fs::create_dir_all(d).with_context(|| format!("creating {}", d.display()))?;
        }
        Ok(())
    }
}

/// Write a file that holds secrets (mode 0600) atomically.
pub fn write_private(path: &Path, contents: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    // unique, so that two programs writing at once never share it
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = path.with_extension(format!("{}-{n}.tmp", std::process::id()));
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .with_context(|| format!("writing {}", tmp.display()))?;
        f.write_all(contents.as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path).with_context(|| format!("renaming into {}", path.display()))?;
    Ok(())
}
