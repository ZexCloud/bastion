//! The Files goal: a file browser for the accounts of the Mail & Cloud server.

use crate::{
    app::*,
    form::{Field, Form},
    net::{nav, need},
    theme::*,
};
use anyhow::Result;
use bastion_core::{
    files::{self, Item, Place},
    netinfo::human_bytes,
    service::{Service, Status},
    stalwart::Account,
};
use ratatui::{
    Frame,
    crossterm::event::{KeyCode, KeyEvent},
    layout::{Constraint, Layout, Rect},
    style::Style,
    text::{Line, Span},
    widgets::{Cell, Paragraph, Row, Table, TableState, Wrap},
};
use std::time::Instant;

#[derive(Default)]
pub struct FilesView {
    /// `None` = the list of accounts
    pub at: Option<Place>,
    pub items: Vec<Item>,
    sel: TableState,
    /// what to select once the folder is read
    want: Option<String>,
    error: String,
    /// the accounts were asked for at
    asked: Option<Instant>,
    /// where the last download went
    to: String,
}

fn running(app: &App) -> bool {
    matches!(Service::Stalwart.status(&app.home), Status::Running(_))
}

pub fn autoload(app: &mut App) {
    if app.files.at.is_none()
        && app.busy.is_none()
        && app.cfg.stalwart.ready()
        && running(app)
        && app.files.asked.is_none_or(|t| t.elapsed().as_secs() >= 60)
    {
        app.files.asked = Some(Instant::now());
        crate::mail::reload(app, None);
    }
}

/// The accounts came in (they are shared with the Mail & Cloud screen).
pub fn accounts_loaded(app: &mut App) {
    if app.files.at.is_none() {
        let n = app.mail.accounts.len();
        let i = app.files.sel.selected().unwrap_or(0);
        app.files
            .sel
            .select((n > 0).then(|| i.min(n.saturating_sub(1))));
    }
}

fn go(app: &mut App, at: Place, want: Option<String>, msg: Option<String>) {
    if app.busy.is_some() {
        return app.say("busy, try again in a moment", false);
    }
    app.files.want = want;
    let c = app.cfg.stalwart.clone();
    app.spawn_job("reading the folder", move || {
        let r = files::list(&c, &at).map_err(|e| format!("{e:#}"));
        Job::Files(at, r, msg.map(Ok))
    });
}

/// Do something in the open folder, then show it again. The message may say what did not work.
fn act(
    app: &mut App,
    what: &str,
    want: Option<String>,
    f: impl FnOnce(&bastion_core::stalwart::StalwartConfig, &Place) -> Result<String> + Send + 'static,
) {
    if app.busy.is_some() {
        return app.say("busy, try again in a moment", false);
    }
    let Some(at) = app.files.at.clone() else {
        return;
    };
    app.files.want = want.or_else(|| current(app).map(|i| i.name));
    let c = app.cfg.stalwart.clone();
    app.spawn_job(what, move || {
        let m = f(&c, &at).map_err(|e| format!("{e:#}"));
        let r = files::list(&c, &at).map_err(|e| format!("{e:#}"));
        Job::Files(at, r, Some(m))
    });
}

pub fn loaded(
    app: &mut App,
    at: Place,
    r: Result<Vec<Item>, String>,
    msg: Option<Result<String, String>>,
) {
    match r {
        Ok(v) => {
            let same = app.files.at.as_ref() == Some(&at);
            let old = app.files.sel.selected().unwrap_or(0);
            let want = app.files.want.take();
            let i = v
                .iter()
                .position(|i| Some(&i.name) == want.as_ref())
                .unwrap_or(if same { old } else { 0 });
            app.files
                .sel
                .select((!v.is_empty()).then(|| i.min(v.len().saturating_sub(1))));
            app.files.items = v;
            app.files.at = Some(at);
            app.files.error.clear();
        }
        Err(e) => {
            app.files.error = e.clone();
            app.say(e, false);
        }
    }
    match msg {
        Some(Ok(m)) => app.say(m, true),
        Some(Err(e)) => app.say(e, false),
        None => {}
    }
}

fn current(app: &App) -> Option<Item> {
    app.files.items.get(app.files.sel.selected()?).cloned()
}

fn account(app: &App) -> Option<Account> {
    app.mail.accounts.get(app.files.sel.selected()?).cloned()
}

pub fn draw(app: &mut App, f: &mut Frame, r: Rect) {
    let line = |t: String, s: Style| Line::from(Span::styled(format!("  {t}"), s));
    if !app.cfg.stalwart.ready() || !running(app) {
        let t = if app.cfg.stalwart.ready() {
            "Mail & Cloud is stopped. Press F3, then s to start it."
        } else {
            "Files live on your Mail & Cloud server. Press F3, then n to set it up; it takes a few minutes."
        };
        f.render_widget(
            Paragraph::new(vec![
                Line::raw(""),
                line(
                    "Your own file storage, like a cloud drive, reachable from all your devices."
                        .into(),
                    bold(text()),
                ),
                Line::raw(""),
                line(t.into(), Style::default().fg(warn())),
            ])
            .wrap(Wrap { trim: false })
            .block(panel("Files", true)),
            r,
        );
        return;
    }
    let rows = Layout::vertical([Constraint::Length(4), Constraint::Min(6)]).split(r);
    let c = &app.cfg.stalwart;
    let max = human_bytes(c.max_file());
    f.render_widget(
        Paragraph::new(vec![
            Line::from(vec![
                Span::styled("  open elsewhere at  ", dim()),
                Span::styled(
                    // with the account, so that it can be used as it is
                    match &app.files.at {
                        Some(p) => format!("{}/dav/file/{}", c.public_url(&app.cfg), p.account),
                        None => format!("{}/dav/file", c.public_url(&app.cfg)),
                    },
                    Style::default().fg(accent()),
                ),
                Span::styled("  (c explains)", dim()),
            ]),
            Line::from(vec![
                Span::styled("  largest file       ", dim()),
                Span::styled(max, Style::default().fg(text())),
                Span::styled(
                    if c.max_file_mb == 0 {
                        "  fits this machine's memory (l changes it)"
                    } else {
                        "  (l changes it)"
                    },
                    dim(),
                ),
            ]),
        ])
        .block(panel("Files", false)),
        rows[0],
    );
    let Some(at) = app.files.at.clone() else {
        let body: Vec<Row> = app
            .mail
            .accounts
            .iter()
            .map(|a| {
                let full = if a.quota == 0 {
                    0.0
                } else {
                    a.used as f64 / a.quota as f64
                };
                Row::new(vec![
                    Cell::from(a.email.clone()).style(bold(text())),
                    Cell::from(if a.quota == 0 {
                        human_bytes(a.used)
                    } else {
                        format!("{} of {}", human_bytes(a.used), human_bytes(a.quota))
                    })
                    .style(if a.quota == 0 {
                        Style::default()
                    } else {
                        Style::default().fg(level(full))
                    }),
                    Cell::from(a.name.clone()).style(dim()),
                ])
            })
            .collect();
        let title = "Accounts   Enter open · L limit the space · r reload";
        if body.is_empty() {
            f.render_widget(
                Paragraph::new(line("looking…".into(), dim())).block(panel(title, true)),
                rows[1],
            );
            return;
        }
        f.render_stateful_widget(
            Table::new(
                body,
                [
                    Constraint::Min(26),
                    Constraint::Length(26),
                    Constraint::Length(24),
                ],
            )
            .header(Row::new(
                ["Account", "Uses (with mail)", "Name"].map(|h| Cell::from(h).style(dim())),
            ))
            .row_highlight_style(selected())
            .block(panel(title, true)),
            rows[1],
            &mut app.files.sel,
        );
        return;
    };
    let parts = Layout::vertical([Constraint::Min(4), Constraint::Length(3)]).split(rows[1]);
    // it looks like a mail address, but here it is only whose files these are
    let title = format!("Files of {}", at.show());
    if app.files.items.is_empty() {
        f.render_widget(
            Paragraph::new(vec![
                Line::raw(""),
                line(
                    "This folder is empty. u puts something in it.".into(),
                    dim(),
                ),
            ])
            .block(panel(title, true)),
            parts[0],
        );
    } else {
        let body: Vec<Row> = app
            .files
            .items
            .iter()
            .map(|i| {
                Row::new(vec![
                    Cell::from(format!("{} {}", if i.dir { "▸" } else { " " }, i.name)).style(
                        if i.dir {
                            bold(accent())
                        } else {
                            Style::default().fg(text())
                        },
                    ),
                    Cell::from(if i.dir {
                        "folder".into()
                    } else {
                        human_bytes(i.size)
                    })
                    .style(dim()),
                    // "Wed, 23 Dec 2026 19:31:43 GMT" without weekday and seconds
                    Cell::from(i.modified.get(5..22).unwrap_or(&i.modified).to_string())
                        .style(dim()),
                ])
            })
            .collect();
        f.render_stateful_widget(
            Table::new(
                body,
                [
                    Constraint::Min(30),
                    Constraint::Length(12),
                    Constraint::Length(18),
                ],
            )
            .header(Row::new(
                ["Name", "Size", "Changed (UTC)"].map(|h| Cell::from(h).style(dim())),
            ))
            .row_highlight_style(selected())
            .block(panel(title, true)),
            parts[0],
            &mut app.files.sel,
        );
    }
    f.render_widget(
        Paragraph::new(hints(&[
            ("Enter", "open"),
            ("Esc", "back"),
            ("u", "put here"),
            ("g", "get"),
            ("n", "new folder"),
            ("e", "rename/move"),
            ("d", "delete"),
        ]))
        .block(panel("", false)),
        parts[1],
    );
}

pub fn key(app: &mut App, k: KeyEvent) {
    if !app.cfg.stalwart.ready() || !running(app) {
        return;
    }
    match k.code {
        KeyCode::Char('c') => {
            let url = app.cfg.stalwart.public_url(&app.cfg);
            let who = match &app.files.at {
                Some(p) => p.account.clone(),
                None => account(app).map_or("you@example.org".into(), |a| a.email),
            };
            app.modal = Modal::Text {
                title: "Your files on your devices (Esc close)".into(),
                lines: [
                    format!("Address    {url}/dav/file/{who}"),
                    format!("User name  {who}"),
                    "Password   the account's password".into(),
                    "The files are kept on this server. The user name looks like a mail address, because".into(),
                    "one account is for mail, calendars and files together; nothing is sent by mail.".into(),
                    String::new(),
                    "KDE (Dolphin): Ctrl+L, paste this, Enter. Then right-click the empty area, Add to Places:".into(),
                    format!(
                        "  {}/dav/file/{who}",
                        url.replacen("https", "webdavs", 1)
                    ),
                    "GNOME (Files): Network, Connect to Server:".into(),
                    format!(
                        "  {}/dav/file/{who}",
                        url.replacen("https", "davs", 1)
                    ),
                    "Windows: Explorer, This PC, Map network drive, the address above.".into(),
                    "macOS: Finder, Go, Connect to Server, the address above.".into(),
                    "Android: a file manager with WebDAV, e.g. Material Files or Round Sync."
                        .into(),
                    "iPhone: an app with WebDAV, e.g. Documents or Owlfiles.".into(),
                ]
                .into(),
                scroll: 0,
            };
            return;
        }
        KeyCode::Char('l') => {
            let c = &app.cfg.stalwart;
            app.modal = Modal::Form(
                FormId::FileLimit,
                Form::new(
                    "Largest file",
                    vec![Field::text(
                        "MiB",
                        if c.max_file_mb == 0 {
                            String::new()
                        } else {
                            c.max_file_mb.to_string()
                        },
                        "empty = what fits the memory. An upload needs about 4 times its size in RAM",
                    )],
                ),
            );
            return;
        }
        _ => {}
    }
    let Some(at) = app.files.at.clone() else {
        let n = app.mail.accounts.len();
        if nav(&mut app.files.sel, n, k) {
            return;
        }
        match (k.code, account(app)) {
            (KeyCode::Char('r'), _) => crate::mail::reload(app, Some("up to date".into())),
            (KeyCode::Enter | KeyCode::Right, Some(a)) => go(
                app,
                Place {
                    account: a.email,
                    path: vec![],
                },
                None,
                None,
            ),
            (KeyCode::Char('L'), Some(a)) => {
                app.modal = Modal::Form(
                    FormId::Quota(a.id),
                    Form::new(
                        &format!("Space for {}", a.email),
                        vec![Field::text(
                            "GiB",
                            if a.quota == 0 {
                                String::new()
                            } else {
                                format!("{}", a.quota as f64 / 1_073_741_824.0)
                            },
                            "for mail, files and everything else; empty = no limit",
                        )],
                    ),
                );
            }
            _ => {}
        }
        return;
    };
    let n = app.files.items.len();
    if nav(&mut app.files.sel, n, k) {
        return;
    }
    let cur = current(app);
    match k.code {
        KeyCode::Esc | KeyCode::Backspace | KeyCode::Left => {
            let mut up = at;
            match up.path.pop() {
                Some(name) => go(app, up, Some(name), None),
                None => {
                    app.files.at = None;
                    app.files.items.clear();
                    let i = app
                        .mail
                        .accounts
                        .iter()
                        .position(|a| a.email == up.account)
                        .unwrap_or(0);
                    app.files.sel.select(Some(i));
                }
            }
        }
        KeyCode::Char('r') => go(app, at, cur.map(|i| i.name), Some("up to date".into())),
        KeyCode::Char('n') => {
            app.modal = Modal::Form(
                FormId::NewFolder,
                Form::new(
                    "New folder",
                    vec![Field::text("Name", "", &format!("in {}", at.show()))],
                ),
            );
        }
        KeyCode::Char('u') => {
            app.modal = Modal::Form(
                FormId::PutFile,
                Form::new(
                    "Put a file or folder here",
                    vec![Field::text(
                        "Path",
                        "",
                        "on this server, e.g. ~/photos or /srv/letter.pdf. It is copied, nothing is replaced",
                    )],
                ),
            );
        }
        _ => {
            let Some(i) = cur else { return };
            match k.code {
                KeyCode::Enter | KeyCode::Right if i.dir => go(app, at.child(&i.name), None, None),
                KeyCode::Enter | KeyCode::Char('g') => {
                    let to = if app.files.to.is_empty() {
                        "~".to_string()
                    } else {
                        app.files.to.clone()
                    };
                    app.modal = Modal::Form(
                        FormId::GetFile(Box::new(i.clone())),
                        Form::new(
                            &format!("Copy '{}' to this server", i.name),
                            vec![Field::text("Folder", to, "nothing in it is replaced")],
                        ),
                    );
                }
                KeyCode::Char('e') => {
                    app.modal = Modal::Form(
                        FormId::RenameFile(i.name.clone()),
                        Form::new(
                            "Rename or move",
                            vec![Field::text(
                                "To",
                                &i.name,
                                "a new name, or a path from the top: Papers/2026/letter.pdf",
                            )],
                        ),
                    );
                }
                KeyCode::Char('d') => {
                    app.modal = Modal::Confirm(
                        format!(
                            "Delete {} '{}'{}? It cannot be undone, except from a backup.",
                            if i.dir { "the folder" } else { "the file" },
                            i.name,
                            if i.dir { " with EVERYTHING in it" } else { "" }
                        ),
                        Action::DeleteFile(i.name),
                    );
                }
                _ => {}
            }
        }
    }
}

pub fn delete(app: &mut App, name: String) {
    act(app, "deleting", None, move |c, at| {
        files::delete(c, at, &name)?;
        Ok(format!("'{name}' deleted"))
    });
}

pub fn submit_folder(app: &mut App, f: &mut Form) -> Result<()> {
    need(app.busy.is_none(), "busy, try again in a moment")?;
    let name = f.get(0).to_string();
    files::check_name(&name)?;
    act(
        app,
        "making the folder",
        Some(name.clone()),
        move |c, at| {
            files::new_folder(c, at, &name)?;
            Ok(format!("'{name}' made"))
        },
    );
    Ok(())
}

pub fn submit_rename(app: &mut App, old: &str, f: &mut Form) -> Result<()> {
    need(app.busy.is_none(), "busy, try again in a moment")?;
    let (old, to) = (old.to_string(), f.get(0).to_string());
    need(!to.is_empty(), "type the new name")?;
    if to == old {
        return Ok(());
    }
    act(app, "renaming", Some(to.clone()), move |c, at| {
        files::rename(c, at, &old, &to)?;
        Ok(format!("'{old}' is now '{to}'"))
    });
    Ok(())
}

pub fn submit_put(app: &mut App, f: &mut Form) -> Result<()> {
    need(app.busy.is_none(), "busy, try again in a moment")?;
    let from = files::local_path(f.get(0))?;
    need(from.exists(), "there is nothing at that path")?;
    let name = from
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    act(app, "copying it in", Some(name), move |c, at| {
        files::upload(c, at, &from)?.say("copied in")
    });
    Ok(())
}

pub fn submit_get(app: &mut App, item: &Item, f: &mut Form) -> Result<()> {
    need(app.busy.is_none(), "busy, try again in a moment")?;
    let to = files::local_path(f.get(0))?;
    need(to.is_dir(), "that folder does not exist")?;
    app.files.to = f.get(0).to_string();
    let item = item.clone();
    act(app, "copying it out", None, move |c, at| {
        files::download(c, at, &item, &to)?.say(&format!("copied to {}", to.display()))
    });
    Ok(())
}

pub fn submit_limit(app: &mut App, f: &mut Form) -> Result<()> {
    need(app.busy.is_none(), "busy, try again in a moment")?;
    let v = f.get(0);
    let mb = if v.is_empty() {
        0
    } else {
        v.parse::<u64>()
            .ok()
            .filter(|n| (1..=4096).contains(n))
            .ok_or_else(|| anyhow::anyhow!("a whole number from 1 to 4096, or empty"))?
    };
    app.cfg.stalwart.max_file_mb = mb;
    app.save();
    let (h, cfg) = (app.home.clone(), app.cfg.clone());
    let ram = app.sys.ram_total;
    app.spawn("setting the limit", move || {
        bastion_core::stalwart::sync_files(&h, &cfg)?;
        let max = cfg.stalwart.max_file();
        Ok(if max.saturating_mul(4) > ram {
            format!(
                "set to {}, but careful: such an upload may need more memory than this machine has",
                human_bytes(max)
            )
        } else {
            format!("files up to {} are accepted", human_bytes(max))
        })
    });
    Ok(())
}

pub fn submit_quota(app: &mut App, id: &str, f: &mut Form) -> Result<()> {
    need(app.busy.is_none(), "busy, try again in a moment")?;
    let v = f.get(0).replace(',', ".");
    let bytes = if v.is_empty() {
        0
    } else {
        let g: f64 = v
            .parse()
            .ok()
            .filter(|g| (0.001..=1_000_000.0).contains(g))
            .ok_or_else(|| anyhow::anyhow!("a number of GiB, e.g. 5 or 0.5, or empty"))?;
        (g * 1_073_741_824.0) as u64
    };
    app.cfg.stalwart.set_quota(id, bytes)?;
    crate::mail::reload(app, Some("saved".into()));
    Ok(())
}
