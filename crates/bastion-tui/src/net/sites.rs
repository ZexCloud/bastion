//! `n` on the Ports tab: a website Bastion hosts itself.

use super::*;
use crate::form::Field;
use bastion_core::{
    ddns,
    ports::{Expose, Kind},
    sites::{self, SiteOptions},
};

const FOREVER: &str = "until I stop it";
const KEEP: &str = "as it is now";
const TIMES: [(&str, u64); 6] = [
    ("1 hour", 3600),
    ("1 day", 86400),
    ("3 days", 3 * 86400),
    ("1 week", 7 * 86400),
    ("30 days", 30 * 86400),
    ("90 days", 90 * 86400),
];

/// "2d 3h left"
pub fn left(e: &Expose) -> String {
    if e.until == 0 {
        String::new()
    } else if e.expired() {
        "time is over".into()
    } else {
        format!("{} left", dur(e.until - ddns::now()))
    }
}

pub fn open(app: &mut App, idx: Option<usize>) {
    let e = idx.map(|i| app.cfg.ports[i].clone());
    let e = e.as_ref();
    let mut times = vec![FOREVER];
    times.extend(TIMES.iter().map(|t| t.0));
    let limited = e.is_some_and(|e| e.until != 0);
    if limited {
        times.insert(0, KEEP);
    }
    let group = super::groups::field(
        app,
        &e.map_or_else(|| super::groups::default_group(app), |e| e.group.clone()),
    );
    let mut fields = vec![
        Field::text(
            "Address",
            e.map(|e| e.hostname.clone()).unwrap_or_default(),
            "the name people will type, e.g. hello.example.org",
        ),
        Field::text(
            "Folder",
            e.map(|e| e.target.clone()).unwrap_or_default(),
            "empty = Bastion makes one with a first page · or your own, e.g. /srv/mysite",
        ),
        Field::choice(
            "Online for",
            &times,
            times[0],
            "it closes by itself after this time (your files stay)",
        ),
        Field::text(
            "Password",
            e.map(|e| e.site.password.clone()).unwrap_or_default(),
            "optional: visitors must type it (any user name). Empty = public",
        ),
        Field::toggle(
            "Automatic",
            e.is_none_or(|e| e.auto),
            "also point the name here and get an HTTPS certificate",
        ),
        group,
    ];
    if idx.is_none() {
        fields.push(Field::text(
            "Heading",
            "Welcome!",
            "for the first page, e.g. Welcome to my homelab",
        ));
        fields.push(Field::text(
            "Text",
            "",
            "for the first page; w opens the page in an editor later",
        ));
    }
    app.modal = Modal::Form(
        FormId::Site(idx),
        Form::new(
            if idx.is_some() {
                "Edit hosted site"
            } else {
                "Host a site"
            },
            fields,
        ),
    );
}

pub fn submit(app: &mut App, idx: Option<usize>, f: &mut Form) -> Result<()> {
    let hostname = super::ports::site_name(f.get(0))?;
    let old = idx.map(|i| app.cfg.ports[i].clone());
    need(
        !app.cfg.ports.iter().enumerate().any(|(i, e)| {
            Some(i) != idx && e.kind.by_name() && e.hostname.eq_ignore_ascii_case(&hostname)
        }),
        "another row already uses that name",
    )?;
    let own = sites::default_folder(&app.home, &hostname);
    let typed = f.get(1).to_string();
    let folder = if typed.is_empty() {
        let (title, text) = if idx.is_none() {
            (f.get(6).to_string(), f.get(7).to_string())
        } else {
            ("Welcome!".into(), String::new())
        };
        sites::starter(&own, &title, &text)?;
        own.canonicalize()?
    } else {
        sites::check_folder(&app.home, &typed)?
    };
    let until = match f.get(2) {
        KEEP => old.as_ref().map_or(0, |e| e.until),
        t => TIMES
            .iter()
            .find(|x| x.0 == t)
            .map_or(0, |x| ddns::now() + x.1),
    };
    let base = hostname.split('.').next().unwrap_or("site").to_string();
    let e = Expose {
        name: match &old {
            Some(o) => o.name.clone(),
            None => super::ports::free_name(app, &base, None),
        },
        kind: Kind::Site,
        public_port: 0,
        target: folder.to_string_lossy().into_owned(),
        hostname,
        enabled: old.as_ref().is_none_or(|e| e.enabled),
        auto: f.yes(4),
        until,
        site: SiteOptions {
            password: f.get(3).to_string(),
        },
        group: bastion_core::groups::tidy(&app.cfg, f.get(5)),
    };
    super::ports::store(app, idx, e);
    Ok(())
}

/// Open the site's page in the user's editor, in the embedded terminal.
pub fn edit_page(app: &mut App, i: usize) {
    let e = &app.cfg.ports[i];
    let page = std::path::Path::new(&e.target).join("index.html");
    let quoted = format!("'{}'", page.to_string_lossy().replace('\'', r"'\''"));
    let cmd = format!(
        r#"e="${{VISUAL:-$EDITOR}}"; [ -n "$e" ] || for x in nano vim vi; do command -v $x >/dev/null && e=$x && break; done; [ -n "$e" ] || {{ echo "no editor found: install nano"; exit 1; }}; $e {quoted}"#
    );
    let name = format!("edit {}", e.name);
    app.terms.run(&app.cfg, name, cmd);
    app.module = Module::Terminal;
}
