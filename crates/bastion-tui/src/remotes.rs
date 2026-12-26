//! `B`, then `o`: copies of the backups on other devices.

use crate::{
    app::*,
    form::{Field, Form},
    net::need,
    theme::*,
};
use anyhow::Result;
use bastion_core::{
    backup::{self, State},
    ddns::now,
    netinfo::human_bytes,
    remote::{self, File, Kind, Remote},
};
use ratatui::{
    Frame,
    crossterm::event::{KeyCode, KeyEvent},
    layout::Rect,
    style::Style,
    text::{Line, Span},
};

pub fn key(app: &mut App, sel: usize, k: KeyEvent) {
    let n = app.cfg.backup.remotes.len();
    let sel = sel.min(n.saturating_sub(1));
    app.modal = Modal::Remotes(sel);
    match k.code {
        KeyCode::Esc | KeyCode::Char('q') => return app.modal = Modal::Backups(0),
        KeyCode::Down | KeyCode::Char('j') => {
            return app.modal = Modal::Remotes((sel + 1).min(n.saturating_sub(1)));
        }
        KeyCode::Up | KeyCode::Char('k') => {
            return app.modal = Modal::Remotes(sel.saturating_sub(1));
        }
        KeyCode::Char('a') => {
            let titles = Kind::ALL.map(Kind::title);
            app.modal = Modal::Form(
                FormId::RemoteKind,
                Form::new(
                    "Copy the backups to another device",
                    vec![Field::choice(
                        "How",
                        &titles,
                        titles[0],
                        "←/→ to choose, Enter for the next step; the list below says what is what",
                    )],
                ),
            );
            return;
        }
        KeyCode::Char('w') => return show_password(app),
        _ => {}
    }
    let Some(r) = app.cfg.backup.remotes.get(sel).cloned() else {
        return;
    };
    let h = app.home.clone();
    match k.code {
        KeyCode::Char('e') => open_form(app, r.kind, Some(sel)),
        KeyCode::Char('K') | KeyCode::Char('i') if r.kind == Kind::Ssh => show_key(app),
        _ if app.busy.is_some() => app.say("busy, try again in a moment", false),
        KeyCode::Char(' ') => {
            app.cfg.backup.remotes[sel].off = !r.off;
            app.save();
        }
        KeyCode::Char('f') if r.kind == Kind::Ssh => {
            app.spawn("forgetting its identity", move || {
                r.forget_identity(&h)?;
                Ok(format!("{} may show a new identity next time", r.name))
            });
        }
        KeyCode::Char('n') => {
            let cfg = app.cfg.clone();
            app.spawn(&format!("copying to {}", r.name), move || {
                backup::send_now(&h, &cfg, Some(&r.name))
            });
        }
        KeyCode::Char('d') => {
            app.modal = Modal::Confirm(
                format!("Forget {}? The copies on it stay.", r.name),
                Action::ForgetRemote(r.name),
            )
        }
        KeyCode::Enter => {
            app.spawn_job(&format!("looking at {}", r.name), move || {
                match r.list(&h) {
                    Ok(v) => Job::RemoteFiles(r.name, v),
                    Err(e) => Job::Failed(format!("{}: {e:#}", r.name)),
                }
            });
        }
        _ => {}
    }
}

/// What to fill in for each kind: address, folder, user, password, more.
fn words(k: Kind) -> [(&'static str, &'static str); 4] {
    match k {
        Kind::Ssh => [
            (
                "Address",
                "of the other machine: 192.168.1.20, or nas.example.org:2222",
            ),
            (
                "Folder",
                "counts from the user's home; / in front = a full path",
            ),
            ("User", "who to log in as over there"),
            (
                "Password",
                "used once to put Bastion's own key there, then forgotten",
            ),
        ],
        Kind::Smb => [
            ("Address", "of the PC, NAS or router: 192.168.1.20"),
            ("Folder", "the share's name first: Backups/bastion"),
            ("User", "of the share; empty = guest"),
            ("Password", "of that user"),
        ],
        Kind::Webdav => [
            (
                "Address",
                "https://cloud.example.org/remote.php/dav/files/NAME",
            ),
            ("Folder", "in there; made if missing"),
            ("User", "of that account"),
            ("Password", "an app password, if the service offers those"),
        ],
        Kind::S3 => [
            (
                "Address",
                "the endpoint: https://s3.eu-central-003.backblazeb2.com",
            ),
            ("Folder", "the bucket's name first: my-bucket/bastion"),
            ("Access key", "its ID"),
            ("Secret key", "the long one"),
        ],
        Kind::Ftp => [
            ("Address", "ftp.example.org; uses TLS"),
            ("Folder", "counts from where you land after the login"),
            ("User", "of that account"),
            ("Password", "of that user"),
        ],
        Kind::Rclone => [
            (
                "Remote",
                "its name in `rclone config`, with a colon: gdrive:",
            ),
            ("Folder", "in there; made if missing"),
            ("", ""),
            ("", ""),
        ],
    }
}

fn open_form(app: &mut App, kind: Kind, idx: Option<usize>) {
    let r = idx
        .and_then(|i| app.cfg.backup.remotes.get(i).cloned())
        .unwrap_or_else(|| Remote {
            kind,
            folder: match kind {
                // the share or bucket has to be typed
                Kind::Smb | Kind::S3 => String::new(),
                _ => format!("bastion-backups/{}", remote::hostname()),
            },
            ..Default::default()
        });
    let w = words(kind);
    let mut f = vec![
        Field::text(w[0].0, &r.at, w[0].1),
        Field::text(w[1].0, &r.folder, w[1].1),
    ];
    if kind != Kind::Rclone {
        f.push(Field::text(w[2].0, &r.user, w[2].1));
        f.push(Field::secret(
            w[3].0,
            if r.secret.is_empty() {
                w[3].1
            } else {
                "is set; leave empty to keep it"
            },
        ));
    }
    if kind == Kind::S3 {
        f.push(Field::text(
            "Region",
            &r.region,
            "part of the endpoint's name: eu-central-003; empty = us-east-1",
        ));
    }
    if matches!(kind, Kind::Webdav | Kind::Ftp) {
        f.push(Field::toggle(
            "Own certificate",
            r.any_cert,
            "only for a device at home that made its certificate itself",
        ));
    }
    app.modal = Modal::Form(
        FormId::Remote(kind, idx),
        Form::new(&format!("{}: {}", kind.title(), kind.about()), f),
    );
}

pub fn submit_kind(app: &mut App, f: &mut Form) -> Result<()> {
    open_form(app, Kind::parse(f.get(0)), None);
    Ok(())
}

pub fn submit(app: &mut App, kind: Kind, idx: Option<usize>, f: &mut Form) -> Result<()> {
    need(app.busy.is_none(), "busy, try again in a moment")?;
    let old = idx.and_then(|i| app.cfg.backup.remotes.get(i).cloned());
    let mut r = Remote {
        kind,
        at: f.get(0).trim_end_matches('/').to_string(),
        folder: f.get(1).trim_end_matches('/').to_string(),
        ..old.clone().unwrap_or_default()
    };
    if kind != Kind::Rclone {
        r.user = f.get(2).into();
        if !f.get(3).is_empty() {
            r.secret = f.fields[3].value.clone();
        }
    }
    if kind == Kind::S3 {
        r.region = f.get(4).into();
    }
    if matches!(kind, Kind::Webdav | Kind::Ftp) {
        r.any_cert = f.yes(4);
    }
    if old.is_none() {
        // by its address, which nobody has to think about
        let host = r.at.rsplit("://").next().unwrap_or(&r.at);
        let host = host.split(['/', ':']).next().unwrap_or(host);
        let base: String = host.chars().take(24).collect();
        r.name = (1..)
            .map(|n| match n {
                1 => base.clone(),
                n => format!("{base} {n}"),
            })
            .find(|n| !app.cfg.backup.remotes.iter().any(|r| r.name == *n))
            .unwrap_or_default();
    }
    r.validate()?;
    let h = app.home.clone();
    app.spawn_job(&format!("trying {}", r.name), move || match r.connect(&h) {
        Ok(m) => Job::RemoteReady(Box::new(r), m),
        Err(e) => Job::Failed(format!("not saved: {e:#}")),
    });
    Ok(())
}

/// It works: keep it, and send the newest backup there.
pub fn ready(app: &mut App, r: Remote, m: String) {
    let b = &mut app.cfg.backup;
    let first = b.remotes.is_empty() && b.password.is_empty();
    if first {
        match remote::new_password() {
            Ok(p) => b.password = p,
            Err(e) => return app.say(format!("{e:#}"), false),
        }
    }
    let i = match b.remotes.iter().position(|x| x.name == r.name) {
        Some(i) => {
            b.remotes[i] = r.clone();
            i
        }
        None => {
            b.remotes.push(r.clone());
            b.remotes.len() - 1
        }
    };
    app.save();
    app.modal = Modal::Remotes(i);
    let (h, cfg) = (app.home.clone(), app.cfg.clone());
    let any = !backup::list(&cfg.backup.folder(&h)).is_empty();
    app.spawn(&format!("copying to {}", r.name), move || {
        if any {
            backup::send_now(&h, &cfg, Some(&r.name))?;
            Ok(format!("{m} · the newest backup is there"))
        } else {
            backup::run(&h, &cfg)
        }
    });
    if first {
        show_password(app);
    }
}

fn show_password(app: &mut App) {
    let p = &app.cfg.backup.password;
    let lines = if p.is_empty() {
        vec![
            String::new(),
            "  The copies are not encrypted: whoever can read the files there can read".into(),
            "  everything, passwords and mail included. Set a password under p.".into(),
        ]
    } else {
        vec![
            String::new(),
            "  Your copies on other devices are encrypted with this password:".into(),
            String::new(),
            format!("      {p}"),
            String::new(),
            "  Write it down and keep it somewhere else than on this server.".into(),
            "  If this server is lost, the copies cannot be opened without it.".into(),
            String::new(),
            "  You see it again with w in this window. To use one of your own: B, then p.".into(),
            "  The files are in the open format 'age': `age -d FILE | tar x` opens them".into(),
            "  without Bastion, too.".into(),
        ]
    };
    app.modal = Modal::Text {
        title: "The password of your backups".into(),
        lines,
        scroll: 0,
    };
}

fn show_key(app: &mut App) {
    match remote::key_line(&app.home) {
        Ok(k) => {
            app.modal = Modal::Text {
                title: "Bastion's key".into(),
                lines: vec![
                    String::new(),
                    "  One line for ~/.ssh/authorized_keys on the other machine. It lets Bastion"
                        .into(),
                    "  move files there and nothing else.".into(),
                    String::new(),
                    k,
                ],
                scroll: 0,
            }
        }
        Err(e) => app.say(format!("{e:#}"), false),
    }
}

pub fn forget(app: &mut App, name: &str) {
    app.cfg.backup.remotes.retain(|r| r.name != name);
    app.save();
    app.modal = Modal::Remotes(0);
}

fn state_line(st: &State, r: &Remote, newest: Option<&str>) -> (String, ratatui::style::Color) {
    let s = st.remotes.get(&r.name).cloned().unwrap_or_default();
    let ago = |t: u64| format!("{} ago", dur(now().saturating_sub(t)));
    match () {
        _ if r.off => ("off".into(), dim_c()),
        _ if !s.error.is_empty() => (format!("✗ {}", s.error), bad()),
        _ if s.ok_at == 0 => ("nothing there yet".into(), dim_c()),
        _ if newest.is_some_and(|n| n != s.last) => {
            (format!("an older one, from {}", ago(s.ok_at)), warn())
        }
        _ => (
            format!(
                "✓ has the newest, since {}",
                dur(now().saturating_sub(s.ok_at))
            ),
            good(),
        ),
    }
}

pub fn draw(app: &App, f: &mut Frame, area: Rect, sel: usize) {
    let b = &app.cfg.backup;
    let st = backup::load_state(&app.home);
    let all = backup::list(&b.folder(&app.home));
    let newest = all.first().map(|s| s.name.as_str());
    let sel = sel.min(b.remotes.len().saturating_sub(1));
    let mut l = vec![Line::raw("")];
    if b.remotes.is_empty() {
        l.push(Line::styled(
            "  Every backup can also go to other devices, so that it survives this one.",
            bold(text()),
        ));
        l.push(Line::raw(""));
        for k in Kind::ALL {
            l.push(Line::from(vec![
                Span::styled(format!("   {:<21}", k.title()), Style::new().fg(accent2())),
                Span::styled(k.about(), dim()),
            ]));
        }
        l.push(Line::raw(""));
        l.push(Line::raw("  Press a to add one. The copies are encrypted."));
    }
    for (i, r) in b.remotes.iter().enumerate() {
        let on = i == sel;
        let (s, c) = state_line(&st, r, newest);
        l.push(Line::from(vec![
            Span::styled(if on { " ▌ " } else { "   " }, bold(accent())),
            Span::styled(
                format!("{:<26}", r.name),
                if on { bold(text()) } else { Style::new() },
            ),
            Span::styled(s, Style::new().fg(c)),
        ]));
        l.push(Line::styled(
            format!("     {} · {}", r.kind.title(), r.place()),
            dim(),
        ));
    }
    if let Some(b) = &app.busy {
        l.push(Line::raw(""));
        l.push(Line::styled(format!("  {b}…"), bold(accent())));
    }
    l.push(Line::raw(""));
    if !b.remotes.is_empty() {
        l.push(Line::styled(
            if b.password.is_empty() {
                "  ! Not encrypted: anybody who can read those files has your passwords and mail (p sets a password)."
            } else {
                "  Encrypted. w shows the password: without it nobody opens the copies, not even you."
            },
            if b.password.is_empty() { Style::new().fg(warn()) } else { dim() },
        ));
        l.push(Line::raw(""));
    }
    let ssh = b.remotes.get(sel).is_some_and(|r| r.kind == Kind::Ssh);
    let mut k = vec![("a", "add")];
    if !b.remotes.is_empty() {
        k.extend([
            ("Enter", "bring back"),
            ("n", "copy now"),
            ("e", "edit"),
            ("space", "on/off"),
            ("d", "forget"),
            ("w", "password"),
        ]);
    }
    if ssh {
        k.push(("i", "key"));
        k.push(("f", "new identity"));
    }
    k.push(("Esc", "back"));
    l.push(hints(&k));
    crate::plugins::boxed(f, area, "Backups on other devices", l, 104);
}

// ------------------------------------------------------------ what is there

pub fn key_files(app: &mut App, from: String, v: Vec<File>, sel: usize, k: KeyEvent) {
    let last = v.len().saturating_sub(1);
    let sel = match k.code {
        KeyCode::Esc | KeyCode::Char('q') => return app.modal = Modal::Remotes(0),
        KeyCode::Down | KeyCode::Char('j') => (sel + 1).min(last),
        KeyCode::Up | KeyCode::Char('k') => sel.saturating_sub(1),
        KeyCode::Enter if !v.is_empty() && app.busy.is_none() => {
            let (h, cfg, file) = (app.home.clone(), app.cfg.clone(), v[sel].name.clone());
            app.spawn_job(
                &format!("getting it from {from}"),
                move || match backup::fetch(&h, &cfg, &from, &file) {
                    Ok(s) => Job::Fetched(s.name),
                    Err(e) => Job::Failed(format!("{e:#}")),
                },
            );
            return app.modal = Modal::Backups(0);
        }
        _ => sel,
    };
    app.modal = Modal::RemoteFiles(from, v, sel);
}

/// It is among the backups here now: choose it there.
pub fn fetched(app: &mut App, name: &str) {
    let v = crate::backups::sets(app);
    let i = v.iter().position(|s| s.name == name).unwrap_or(0);
    app.modal = Modal::Backups(i);
    app.say("it is here now: Enter brings it back", true);
}

pub fn draw_files(f: &mut Frame, area: Rect, from: &str, v: &[File], sel: usize) {
    let mut l = vec![Line::raw("")];
    if v.is_empty() {
        l.push(Line::raw("  There are no backups in that folder."));
    }
    let room = (area.height as usize).saturating_sub(8).max(3);
    for (i, x) in v
        .iter()
        .enumerate()
        .skip((sel + 1).saturating_sub(room))
        .take(room)
    {
        let on = i == sel;
        let d = x.name.trim_start_matches("bastion-");
        let when = match (
            d.get(..4),
            d.get(4..6),
            d.get(6..8),
            d.get(9..11),
            d.get(11..13),
        ) {
            (Some(y), Some(m), Some(d), Some(h), Some(n)) => format!("{y}-{m}-{d} {h}:{n}"),
            _ => d.to_string(),
        };
        l.push(Line::from(vec![
            Span::styled(if on { " ▌ " } else { "   " }, bold(accent())),
            Span::styled(
                format!("{when:<20}"),
                if on { bold(text()) } else { Style::new() },
            ),
            Span::styled(format!("{:<12}", human_bytes(x.size)), dim()),
            Span::styled(
                if x.name.ends_with(".age") {
                    "encrypted"
                } else {
                    "open"
                },
                dim(),
            ),
        ]));
    }
    l.push(Line::raw(""));
    l.push(hints(&[("Enter", "get it here"), ("Esc", "back")]));
    crate::plugins::boxed(f, area, &format!("Backups on {from}"), l, 70);
}
