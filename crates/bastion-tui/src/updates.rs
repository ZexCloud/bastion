//! `U`: check for a newer Bastion on GitHub and install it.

use crate::{
    app::*,
    form::{Field, Form},
};
use anyhow::Result;
use bastion_core::selfupdate;

pub fn open(app: &mut App) {
    app.modal = Modal::Form(
        FormId::Updates,
        Form::new(
            &format!("Updates · installed {}", selfupdate::current()),
            vec![Field::toggle(
                "Pre-releases",
                app.cfg.update.prereleases,
                "off = stable only · on = also test builds · Enter checks",
            )],
        ),
    );
}

pub fn submit(app: &mut App, f: &mut Form) -> Result<()> {
    app.cfg.update.prereleases = f.yes(0);
    app.save();
    let pre = app.cfg.update.prereleases;
    let tx = app.tx.clone();
    if app.busy.is_some() {
        anyhow::bail!("busy, wait for the current task");
    }
    app.busy = Some("checking for updates".into());
    std::thread::spawn(move || {
        let _ = tx.send(match selfupdate::check(pre) {
            Ok(u) => Job::Update(u.map(Box::new)),
            Err(e) => Job::Failed(format!("{e:#}")),
        });
    });
    Ok(())
}

/// Start the install in the background.
pub fn run(app: &mut App, u: Box<selfupdate::Update>, how: selfupdate::Priv) {
    let h = app.home.clone();
    app.spawn("updating Bastion", move || selfupdate::apply(&h, &u, how));
}

/// The popup: Bastion's folder belongs to root, so ask for the sudo password.
pub fn ask_password(app: &mut App, u: Box<selfupdate::Update>) {
    app.modal = Modal::Form(
        FormId::Sudo(u),
        Form::new(
            "sudo password",
            vec![Field::secret(
                "Password",
                "Bastion lives in a folder only root can write. Used once for sudo, never saved",
            )],
        ),
    );
}

pub fn submit_password(app: &mut App, u: &selfupdate::Update, f: &mut Form) -> Result<()> {
    use zeroize::Zeroize;
    let pw = zeroize::Zeroizing::new(f.get(0).to_string());
    f.fields[0].value.zeroize();
    anyhow::ensure!(!pw.is_empty(), "type your password");
    selfupdate::check_password(&pw)?;
    run(app, Box::new(u.clone()), selfupdate::Priv::Password(pw));
    Ok(())
}

/// Make Bastion start at boot: a service for the whole machine, so root is needed once.
pub fn install_service(app: &mut App) {
    use selfupdate::{Access, Priv};
    match selfupdate::sudo_state() {
        Access::Direct | Access::Passwordless => run_install(app, Priv::NoPrompt),
        Access::NeedsPassword => {
            app.modal = Modal::Form(
                FormId::SudoService,
                Form::new(
                    "sudo password",
                    vec![Field::secret(
                        "Password",
                        "to start Bastion at every boot. Used once for sudo, never saved",
                    )],
                ),
            );
        }
        Access::NoSudo => app.say(
            "sudo is not installed: run `bastion daemon install --system` as root",
            false,
        ),
    }
}

fn run_install(app: &mut App, how: selfupdate::Priv) {
    let h = app.home.clone();
    app.spawn("setting up the start at boot", move || {
        bastion_core::daemon::install_unit(&h, true, how)
    });
}

pub fn submit_service(app: &mut App, f: &mut Form) -> Result<()> {
    use zeroize::Zeroize;
    let pw = zeroize::Zeroizing::new(f.get(0).to_string());
    f.fields[0].value.zeroize();
    anyhow::ensure!(!pw.is_empty(), "type your password");
    anyhow::ensure!(app.busy.is_none(), "busy, try again in a moment");
    selfupdate::check_password(&pw)?;
    run_install(app, selfupdate::Priv::Password(pw));
    Ok(())
}
