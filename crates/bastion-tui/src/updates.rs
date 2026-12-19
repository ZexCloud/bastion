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
