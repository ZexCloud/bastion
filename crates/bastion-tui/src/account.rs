//! `W`: the service account Bastion runs as, and who may open it.

use crate::{
    app::*,
    form::{Field, Form},
};
use anyhow::{Result, ensure};
use bastion_core::{
    account,
    selfupdate::{self, Access, Priv, sudo_state},
};

const OWN: &str = "its own account";
const ME: &str = "just my user";

/// The password typed in field `i`, checked. Empty is fine when sudo wants none.
pub fn password(app: &App, f: &mut Form, i: usize) -> Result<Priv> {
    use zeroize::Zeroize;
    ensure!(app.busy.is_none(), "busy, try again in a moment");
    if f.fields.len() <= i {
        return Ok(Priv::NoPrompt);
    }
    let pw = zeroize::Zeroizing::new(f.get(i).to_string());
    f.fields[i].value.zeroize();
    ensure!(!pw.is_empty(), "type your password");
    selfupdate::check_password(&pw)?;
    Ok(Priv::Password(pw))
}

fn with_password(mut v: Vec<Field>, why: &str) -> Vec<Field> {
    if sudo_state() == Access::NeedsPassword {
        v.push(Field::secret("Your password", why));
    }
    v
}

/// On a machine where Bastion is new: how should it run?
pub fn first(app: &mut App) {
    if account::possible(&app.home).is_ok() && sudo_state() != Access::NoSudo {
        ask(app);
    }
}

fn ask(app: &mut App) {
    let fields = vec![Field::choice(
        "Run Bastion as",
        &[OWN, ME],
        OWN,
        "its own account = best for a server: starts at boot, never root",
    )];
    app.modal = Modal::Form(
        FormId::Account,
        Form::new(
            "How should Bastion run on this machine?",
            with_password(
                fields,
                "to make the account. Used once for sudo, never saved",
            ),
        ),
    );
}

pub fn open(app: &mut App) {
    if !account::inside() {
        return match account::possible(&app.home) {
            Ok(()) => ask(app),
            Err(e) => app.say(format!("{e:#}"), false),
        };
    }
    if sudo_state() == Access::NoSudo {
        return app.say("changing this needs sudo", false);
    }
    let who = account::members().join(", ");
    let fields = vec![
        Field::text(
            "Let in",
            "",
            "a user of this machine, who can then type bastion or bst",
        ),
        Field::text(
            "Take out",
            "",
            "someone who should not open Bastion any more",
        ),
    ];
    app.modal = Modal::Form(
        FormId::Members,
        Form::new(
            &format!(
                "Who may open Bastion: {}",
                if who.is_empty() { "nobody yet" } else { &who }
            ),
            with_password(fields, "used once for sudo, never saved"),
        ),
    );
}

pub fn submit(app: &mut App, f: &mut Form) -> Result<()> {
    if f.get(0) == ME {
        // saved, so that it is not asked again
        app.save();
        app.say("fine: Bastion runs as you. W asks again", true);
        return Ok(());
    }
    let how = password(app, f, 1)?;
    let me = account::person();
    app.spawn_job(
        "making the service account",
        move || match account::install(me.as_deref(), how) {
            Ok(_) => Job::Moved,
            Err(e) => Job::Failed(format!("{e:#}")),
        },
    );
    Ok(())
}

pub fn submit_members(app: &mut App, f: &mut Form) -> Result<()> {
    let (add, out) = (f.get(0).trim().to_string(), f.get(1).trim().to_string());
    ensure!(
        add.is_empty() != out.is_empty(),
        "fill in one of the two names"
    );
    let how = password(app, f, 2)?;
    app.spawn("changing who may open Bastion", move || {
        let on = !add.is_empty();
        account::allow(if on { &add } else { &out }, on, how)
    });
    Ok(())
}
