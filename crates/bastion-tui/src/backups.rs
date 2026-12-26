//! `B`: backups of everything, and bringing them back.

use crate::{
    app::*,
    form::{Field, Form},
    net::need,
    theme::*,
};
use anyhow::Result;
use bastion_core::{
    backup::{self, BackupConfig, Part, Set},
    ddns::now,
    netinfo::human_bytes,
};
use ratatui::{
    Frame,
    crossterm::event::{KeyCode, KeyEvent},
    layout::Rect,
    style::Style,
    text::{Line, Span},
    widgets::{Clear, Paragraph, Wrap},
};

pub fn open(app: &mut App) {
    app.modal = Modal::Backups(0);
}

pub fn sets(app: &App) -> Vec<Set> {
    let mut v = backup::list(&app.cfg.backup.folder(&app.home));
    // those only on the second drive, e.g. after moving to a new machine
    if !app.cfg.backup.copy_to.is_empty() {
        for s in backup::list(app.cfg.backup.copy_to.as_ref()) {
            if !v.iter().any(|x| x.name == s.name) {
                v.push(s);
            }
        }
        v.sort_by_key(|s| std::cmp::Reverse(s.info.time));
    }
    v
}

fn run(app: &mut App) {
    let (h, cfg) = (app.home.clone(), app.cfg.clone());
    app.spawn("backing up", move || {
        let m = backup::run(&h, &cfg)?;
        if cfg.backup.on() {
            bastion_core::daemon::start(&h)?;
        }
        Ok(m)
    });
}

pub fn key(app: &mut App, sel: usize, k: KeyEvent) {
    let v = sets(app);
    let sel = sel.min(v.len().saturating_sub(1));
    app.modal = Modal::Backups(sel);
    match k.code {
        KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('B') => app.modal = Modal::None,
        KeyCode::Down | KeyCode::Char('j') => {
            app.modal = Modal::Backups((sel + 1).min(v.len().saturating_sub(1)))
        }
        KeyCode::Up | KeyCode::Char('k') => app.modal = Modal::Backups(sel.saturating_sub(1)),
        _ if app.busy.is_some() => app.say("busy, try again in a moment", false),
        KeyCode::Char('b') => run(app),
        KeyCode::Char('a') => {
            let on = !app.cfg.backup.on();
            app.cfg.backup.auto = Some(on);
            app.save();
            if !on {
                app.say("no more nightly backups; the ones there are stay", true);
            } else if v
                .first()
                .is_none_or(|s| now().saturating_sub(s.info.time) > 86400)
            {
                run(app);
            } else {
                let h = app.home.clone();
                app.spawn("switching on", move || {
                    bastion_core::daemon::start(&h)?;
                    Ok("a backup is made every night".into())
                });
            }
        }
        KeyCode::Char('o') => app.modal = Modal::Remotes(0),
        KeyCode::Char('p') => {
            let b = &app.cfg.backup;
            app.modal = Modal::Form(
                FormId::BackupSettings,
                Form::new(
                    "Backup settings",
                    vec![
                        Field::text(
                            "Second copy",
                            &b.copy_to,
                            "a folder on another disk, e.g. /mnt/usb/bastion · empty = none",
                        ),
                        Field::text(
                            "Keep",
                            b.keep.to_string(),
                            "how many backups, older ones go",
                        ),
                        Field::text(
                            "Hour",
                            b.hour.to_string(),
                            "0-23, when the nightly one starts",
                        ),
                        Field::text(
                            "Folder",
                            &b.folder,
                            "empty = 'backups' in Bastion's own folder",
                        ),
                        Field::text(
                            "Password",
                            &b.password,
                            "locks copies on other devices; write it down · empty = not locked",
                        ),
                    ],
                ),
            );
        }
        KeyCode::Enter => {
            let Some(s) = v.get(sel) else { return };
            let mut what = vec!["everything"];
            what.extend(s.info.parts.iter().map(|p| p.title()));
            app.modal = Modal::Form(
                FormId::Restore(s.path.clone()),
                Form::new(
                    "Bring back from this backup",
                    vec![Field::choice(
                        "What",
                        &what,
                        what[0],
                        "←/→ to choose. What is there now is kept aside, not deleted",
                    )],
                ),
            );
        }
        _ => {}
    }
}

pub fn submit_settings(app: &mut App, f: &mut Form) -> Result<()> {
    let num = |i: usize, what: &str| {
        f.get(i)
            .parse::<usize>()
            .map_err(|_| anyhow::anyhow!("{what} must be a number"))
    };
    let b = BackupConfig {
        copy_to: f.get(0).trim_end_matches('/').to_string(),
        keep: num(1, "keep")?,
        hour: num(2, "the hour")?.min(255) as u8,
        folder: f.get(3).trim_end_matches('/').to_string(),
        password: f.get(4).to_string(),
        ..app.cfg.backup.clone()
    };
    b.validate()?;
    app.cfg.backup = b;
    app.save();
    app.modal = Modal::Backups(0);
    Ok(())
}

pub fn submit_restore(app: &mut App, path: &std::path::Path, f: &mut Form) -> Result<()> {
    need(app.busy.is_none(), "busy, try again in a moment")?;
    let set = sets(app)
        .into_iter()
        .find(|s| s.path == path)
        .ok_or_else(|| anyhow::anyhow!("that backup is gone"))?;
    let want: Vec<Part> = set
        .info
        .parts
        .iter()
        .copied()
        .filter(|p| f.get(0) == "everything" || f.get(0) == p.title())
        .collect();
    app.modal = Modal::Confirm(
        format!(
            "Bring back {} as of {}? Everything newer in it is set aside, and it is offline for a moment.",
            f.get(0),
            age(set.info.time)
        ),
        Action::Restore(Box::new(set), want),
    );
    Ok(())
}

pub fn restore(app: &mut App, set: Set, want: Vec<Part>) {
    let h = app.home.clone();
    app.spawn("bringing it back", move || backup::restore(&h, &set, &want));
}

fn age(t: u64) -> String {
    format!("{} ago", dur(now().saturating_sub(t)))
}

pub fn draw(app: &App, f: &mut Frame, area: Rect, sel: usize) {
    let b = &app.cfg.backup;
    let st = backup::load_state(&app.home);
    let v = sets(app);
    let mut l: Vec<Line> = vec![
        Line::raw(""),
        Line::from(vec![
            Span::raw("  Every night:  "),
            if b.on() {
                pill("● on", good())
            } else {
                pill("○ off", dim_c())
            },
            Span::styled(
                if b.on() {
                    format!(
                        "   at {}:00, the last {} are kept   (a switches it off)",
                        b.hour, b.keep
                    )
                } else {
                    "   a switches it on and makes the first one".into()
                },
                dim(),
            ),
        ]),
        Line::from(Span::styled(
            format!(
                "  Contains:     {}",
                backup::parts(&app.home, &app.cfg)
                    .iter()
                    .map(|p| p.title())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            dim(),
        )),
        Line::from(Span::styled(
            format!("  Folder:       {}", b.folder(&app.home).display()),
            dim(),
        )),
        Line::from(Span::styled(
            format!(
                "  Second copy:  {}",
                if b.copy_to.is_empty() {
                    "none (p)"
                } else {
                    &b.copy_to
                }
            ),
            dim(),
        )),
    ];
    let newest = v.first().map(|s| s.name.clone());
    let (all, have) = (
        b.remotes.iter().filter(|r| !r.off).count(),
        b.remotes
            .iter()
            .filter(|r| !r.off)
            .filter(|r| {
                st.remotes
                    .get(&r.name)
                    .is_some_and(|s| Some(&s.last) == newest.as_ref())
            })
            .count(),
    );
    l.push(Line::from(vec![
        Span::styled("  Other devices: ", dim()),
        match all {
            0 => Span::styled("none (o): over SSH, Windows shares, WebDAV, S3 ...", dim()),
            _ => Span::styled(
                format!("{have} of {all} have the newest one (o)"),
                Style::default().fg(if have == all { good() } else { warn() }),
            ),
        },
    ]));
    if app.busy.is_some() {
        l.push(Line::from(Span::styled("  working…", bold(accent()))));
    }
    for e in [&st.error, &st.copy_error] {
        if !e.is_empty() {
            l.push(Line::from(Span::styled(
                format!("  ✗ {e}"),
                Style::default().fg(bad()),
            )));
        }
    }
    if backup::same_disk(&app.home, &app.cfg) {
        l.push(Line::from(Span::styled(
            "  All of it is on one disk. If that fails, the backups go with it: press o to copy them to another device, or p for a USB drive.",
            Style::default().fg(warn()),
        )));
    }
    l.push(Line::raw(""));
    if v.is_empty() {
        l.push(Line::from(Span::styled("  No backups yet.", dim())));
    }
    let room = (area.height as usize).saturating_sub(l.len() + 8).max(3);
    let skip = (sel + 1).saturating_sub(room);
    for (i, s) in v.iter().enumerate().skip(skip).take(room) {
        let what: Vec<&str> = s.info.parts.iter().map(|p| p.id()).collect();
        l.push(Line::from(vec![
            Span::styled(if i == sel { " ▌ " } else { "   " }, bold(accent())),
            Span::styled(
                format!("{:<26}", s.name.trim_start_matches("bastion-")),
                if i == sel {
                    bold(text())
                } else {
                    Style::default()
                },
            ),
            Span::styled(
                format!(
                    "{:<16}{:<11}{}",
                    age(s.info.time),
                    human_bytes(s.info.bytes),
                    what.join(" ")
                ),
                dim(),
            ),
        ]));
    }
    l.push(Line::raw(""));
    l.push(Line::from(Span::styled(
        "  The backups here and on a USB drive are not encrypted, and hold your passwords, keys and mail.",
        dim(),
    )));
    let w = 100.min(area.width);
    let inner = w.saturating_sub(2).max(1) as usize;
    let tall: usize = l.iter().map(|x| x.width().div_ceil(inner).max(1)).sum();
    let h = (tall as u16 + 4).min(area.height);
    let r = Rect {
        x: area.x + (area.width - w) / 2,
        y: area.y + (area.height - h) / 2,
        width: w,
        height: h,
    };
    f.render_widget(Clear, r);
    let block = panel("Backups", true);
    let i = block.inner(r);
    f.render_widget(block, r);
    f.render_widget(
        Paragraph::new(l).wrap(Wrap { trim: false }),
        Rect {
            height: i.height.saturating_sub(1),
            ..i
        },
    );
    f.render_widget(
        Paragraph::new(hints(&[
            ("a", if b.on() { "switch off" } else { "switch on" }),
            ("b", "back up now"),
            ("o", "other devices"),
            ("Enter", "bring back"),
            ("p", "settings"),
            ("Esc", "close"),
        ])),
        Rect {
            y: i.y + i.height.saturating_sub(1),
            height: 1.min(i.height),
            ..i
        },
    );
}
