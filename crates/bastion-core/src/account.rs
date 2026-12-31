//! The service account: Bastion runs as a user of its own (`bastion`), which nobody can log in as.
//! Whoever is in the group `bastion` may open it. Their command stays behind as a small helper
//! (see [`crate::helper`]) that does the few jobs that need root.

use crate::{
    helper,
    paths::Home,
    selfupdate::{Priv, own_exe, sudo_run, uid},
};
use anyhow::{Context, Result, bail};
use nix::unistd::{Gid, Group, User, getegid, getgroups};
use serde::{Deserialize, Serialize};
use std::{
    ffi::OsString,
    os::unix::{fs::MetadataExt, process::CommandExt},
    path::{Path, PathBuf},
    process::Command,
};

/// The user, and the group of those who may open Bastion.
pub const NAME: &str = "bastion";
const HOME: &str = "/var/lib/bastion";
const FILE: &str = "/etc/bastion/account.toml";
const SUDOERS: &str = "/etc/sudoers.d/bastion";
/// The dashboard asks to be opened again (after an update).
pub const AGAIN: i32 = 75;

/// Written by the setup, so that `bastion` knows where to go.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    pub home: PathBuf,
    pub exe: PathBuf,
}

pub fn load() -> Option<Account> {
    // only root may say what is run here
    let m = std::fs::metadata(FILE).ok()?;
    if m.uid() != 0 || m.mode() & 0o022 != 0 {
        return None;
    }
    toml::from_str(&std::fs::read_to_string(FILE).ok()?).ok()
}

fn account_uid() -> Option<u32> {
    Some(User::from_name(NAME).ok()??.uid.as_raw())
}

/// Is this program running as the service account?
pub fn inside() -> bool {
    load().is_some() && account_uid() == Some(uid())
}

/// Who may open Bastion.
pub fn members() -> Vec<String> {
    Group::from_name(NAME)
        .ok()
        .flatten()
        .map(|g| g.mem)
        .unwrap_or_default()
}

/// The person at the keyboard; behind `sudo`, who called it.
pub fn person() -> Option<String> {
    if uid() == 0
        && let Ok(u) = std::env::var("SUDO_USER")
        && u != "root"
    {
        return Some(u);
    }
    let u = User::from_uid(nix::unistd::getuid()).ok()??;
    (!u.uid.is_root()).then_some(u.name)
}

// ---------------------------------------------------------------- setting it up

/// Why it cannot be set up here, in words for the person.
pub fn possible(h: &Home) -> Result<()> {
    if load().is_some() {
        bail!("Bastion already has its service account");
    }
    if !crate::daemon::has_systemd() {
        bail!("this needs systemd, which this machine does not use");
    }
    let has = |n: &str| {
        ["/usr/sbin", "/sbin", "/usr/bin"]
            .iter()
            .any(|d| Path::new(d).join(n).exists())
    };
    if !has("useradd") || !has("usermod") {
        bail!("the programs useradd and usermod are missing (package passwd or shadow)");
    }
    if !has("sudo") {
        bail!("sudo is missing: install it as root first (apt install sudo)");
    }
    let unit = Path::new("/etc/systemd/system").join(crate::daemon::UNIT_NAME);
    let cfg = crate::Config::load(h)?;
    if unit.exists() || !crate::restart::items(h, &cfg).is_empty() {
        bail!(
            "the Bastion in {} is in use on this machine, and two would fight over the ports. The service account is for a machine where Bastion is new",
            h.root.display()
        );
    }
    Ok(())
}

/// May only root change this program? If not, whoever can would become the service account.
fn roots_own(exe: &Path) -> bool {
    exe.ancestors()
        .all(|p| std::fs::metadata(p).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o002 == 0))
}

fn sibling(exe: &Path) -> PathBuf {
    exe.with_file_name("bst")
}

pub fn sudoers(exe: &Path) -> Result<String> {
    let e = exe.display().to_string();
    if !e
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "/._-".contains(c))
    {
        bail!("{e}: this path cannot be used here");
    }
    Ok(format!(
        "# Made by Bastion. Members of the group \"{NAME}\" may open it; it runs as the user \"{NAME}\".\n%{NAME} ALL=({NAME}) NOPASSWD: {e}, {}\n",
        sibling(exe).display()
    ))
}

const SETUP: &str = r#"set -e
PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH
name=$1 home=$2 member=$3 src=$4 exe=$5 sudoers=$6 account=$7 unit=$8
umask 022
if id -u "$name" >/dev/null 2>&1; then
  # not somebody's own account that happens to have this name
  case "$(getent passwd "$name" | cut -d: -f7)" in */nologin|*/false) ;;
    *) echo "there already is a user called $name, whom somebody may log in as" >&2; exit 1;; esac
  getent group "$name" >/dev/null || groupadd --system "$name"
else
  getent group "$name" >/dev/null || groupadd --system "$name"
  nologin=/usr/sbin/nologin; [ -x "$nologin" ] || nologin=/bin/false
  useradd --system --gid "$name" --home-dir "$home" --no-create-home --shell "$nologin" --comment "Bastion" "$name"
fi
install -d -o "$name" -g "$name" -m 0750 "$home" "$home/logs"
# systemd would make it root's
[ -e "$home/logs/daemon.log" ] || install -o "$name" -g "$name" -m 0640 /dev/null "$home/logs/daemon.log"
if [ "$src" != "$exe" ]; then
  mkdir -p "$(dirname "$exe")"
  for f in "$exe" "$(dirname "$exe")/bst"; do install -m 0755 "$src" "$f.update"; mv -f "$f.update" "$f"; done
fi
mkdir -p /etc/bastion /etc/sudoers.d
new=$(mktemp); printf %s "$sudoers" > "$new"
visudo -cqf "$new" >&2 || { rm -f "$new"; echo "sudo does not accept the new rule" >&2; exit 1; }
install -m 0440 "$new" /etc/sudoers.d/bastion; rm -f "$new"
printf %s "$unit" > /etc/systemd/system/bastion.service
[ -z "$member" ] || usermod -aG "$name" "$member"
printf %s "$account" > /etc/bastion/account.toml
systemctl daemon-reload
systemctl enable bastion.service
systemctl restart bastion.service
"#;

/// Make the account, or repair what belongs to it. `member` may open Bastion from now on.
pub fn install(member: Option<&str>, how: Priv) -> Result<String> {
    let src = std::fs::canonicalize(own_exe()?)?;
    let acc = load().unwrap_or_else(|| Account {
        home: HOME.into(),
        exe: if roots_own(&src) {
            src.with_file_name("bastion")
        } else {
            "/usr/local/bin/bastion".into()
        },
    });
    // only ever put a program there that is not there yet
    let src = if roots_own(&acc.exe) {
        acc.exe.clone()
    } else {
        src
    };
    let h = Home {
        root: acc.home.clone(),
    };
    let unit = crate::daemon::unit_text(&h, &acc.exe, Some(NAME));
    let mut args: Vec<OsString> = vec!["sh".into(), "-c".into(), SETUP.into()];
    args.extend([
        "bastion-setup".into(),
        NAME.into(),
        acc.home.clone().into(),
        member.unwrap_or("").into(),
        src.into(),
        acc.exe.clone().into(),
        sudoers(&acc.exe)?.into(),
        toml::to_string(&acc)?.into(),
        unit.into(),
    ]);
    sudo_run(&args, how).context("setting up the service account")?;
    for _ in 0..20 {
        std::thread::sleep(std::time::Duration::from_millis(250));
        if Command::new("systemctl")
            .args(["is-active", "--quiet", crate::daemon::UNIT_NAME])
            .status()
            .is_ok_and(|s| s.success())
        {
            return Ok(format!(
                "Bastion runs as the user {NAME} and starts at every boot. Its files are in {}",
                acc.home.display()
            ));
        }
    }
    bail!(
        "the account is there, but the service does not run: journalctl -u {} says why",
        crate::daemon::UNIT_NAME
    )
}

/// Restart the background process through systemd.
pub fn restart_service(how: Priv) -> Result<()> {
    let args = ["systemctl", "restart", crate::daemon::UNIT_NAME].map(OsString::from);
    sudo_run(&args, how).context("restarting the background process")
}

/// Let someone open Bastion, or no longer.
pub fn allow(name: &str, on: bool, how: Priv) -> Result<String> {
    if helper::active() {
        return helper::ask(
            helper::Job::Allow {
                name: name.into(),
                on,
            },
            how,
        );
    }
    if load().is_none() {
        bail!("Bastion has no service account here yet (bastion setup)");
    }
    match User::from_name(name)? {
        None => bail!("there is no user '{name}' on this machine"),
        Some(u) if u.uid.is_root() => bail!("root may do everything anyway"),
        _ => {}
    }
    if !on && !members().iter().any(|m| m == name) {
        bail!("{name} is not in the group {NAME}");
    }
    let script = if on {
        r#"PATH=/usr/sbin:/usr/bin:/sbin:/bin; usermod -aG "$2" "$1""#
    } else {
        r#"PATH=/usr/sbin:/usr/bin:/sbin:/bin; gpasswd -d "$1" "$2" >/dev/null"#
    };
    let args = ["sh", "-c", script, "bastion-access", name, NAME].map(OsString::from);
    sudo_run(&args, how)?;
    Ok(if on {
        format!("{name} may open Bastion now, by typing bastion or bst")
    } else {
        format!("{name} may no longer open Bastion, once they have logged out")
    })
}

// ---------------------------------------------------------------- going there

/// Go to the service account, if there is one. `Some` = done, end with this code.
/// `None` = carry on in this process, on the folder [`home`] names.
pub fn enter(explicit: Option<&Path>, socket: Option<&Path>) -> Result<Option<i32>> {
    let Some(acc) = load() else { return Ok(None) };
    let there = account_uid().with_context(|| format!("the user {NAME} is gone"))?;
    if uid() == there {
        if let Some(s) = socket {
            // a password is typed here: other programs of this account may not look into it
            nix::sys::prctl::set_dumpable(false)?;
            helper::connect(s)?;
        }
        return Ok(None);
    }
    // somebody's own Bastion, next to the one of the machine
    let own = explicit
        .map(Path::to_path_buf)
        .or_else(|| std::env::var_os("BASTION_HOME").map(PathBuf::from));
    if own.is_some_and(|o| o != acc.home) {
        return Ok(None);
    }
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if !acc.exe.is_file() {
        bail!("{} is gone: install Bastion again", acc.exe.display());
    }
    // the one that is kept up to date
    if own_exe()?.parent() != acc.exe.parent() {
        let e = Command::new(&acc.exe).args(&args).exec();
        bail!("could not run {}: {e}", acc.exe.display());
    }
    if uid() != 0 {
        join(&acc, &args)?;
    }
    helper::host(&acc, there, &args).map(Some)
}

/// The folder to work on when nothing else is named.
pub fn home() -> Option<PathBuf> {
    inside().then(|| load().map(|a| a.home))?
}

/// Only members may go on. Who was added after logging in gets the group here.
fn join(acc: &Account, args: &[OsString]) -> Result<()> {
    let group = Group::from_name(NAME)?.with_context(|| format!("the group {NAME} is gone"))?;
    let has = |g: Gid| g == group.gid;
    if has(getegid()) || getgroups()?.into_iter().any(has) {
        return Ok(());
    }
    let me = person().unwrap_or_default();
    if !group.mem.contains(&me) {
        bail!(
            "only members of the group {NAME} may open Bastion on this machine. If you may use sudo, let yourself in with: bastion access add {me}"
        );
    }
    let line = std::iter::once(acc.exe.as_os_str())
        .chain(args.iter().map(OsString::as_os_str))
        .map(|a| format!("'{}'", a.to_string_lossy().replace('\'', r"'\''")))
        .collect::<Vec<_>>()
        .join(" ");
    let e = Command::new("sg")
        .args([NAME, "-c", &format!("exec {line}")])
        .exec();
    bail!("you may open Bastion after logging out and in again ({e})")
}

/// Take the way in and the service away. The account and its files stay.
pub fn remove(how: Priv) -> Result<String> {
    let Some(a) = load() else {
        bail!("Bastion has no service account here");
    };
    let script = format!(
        "systemctl disable --now {}; rm -f {SUDOERS} {FILE} /etc/systemd/system/{}; systemctl daemon-reload",
        crate::daemon::UNIT_NAME,
        crate::daemon::UNIT_NAME
    );
    sudo_run(&["sh", "-c", &script].map(OsString::from), how)?;
    Ok(format!(
        "Bastion's service is gone. What it started may still run until the next reboot. Kept: the user {NAME} and everything in {}",
        a.home.display()
    ))
}
