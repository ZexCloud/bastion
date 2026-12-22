//! `!`: what is set up wrong, with Enter to fix it and `c` to test every site end to end.
//! The findings are gathered off the UI thread and also announced after a save.

use crate::{
    app::{App, Job, Modal},
    theme::*,
};
use bastion_core::check::{self, Issue};
use ratatui::{
    Frame,
    crossterm::event::{KeyCode, KeyEvent},
    layout::Rect,
    text::{Line, Span},
    widgets::{Clear, Paragraph, Wrap},
};
use std::{
    sync::mpsc,
    time::{Duration, Instant},
};

const EVERY: Duration = Duration::from_secs(10);

#[derive(Default)]
pub struct Health {
    pub issues: Vec<Issue>,
    at: Option<Instant>,
    pending: Option<mpsc::Receiver<Vec<Issue>>>,
    /// the config was just saved: say so if that created a problem
    announce: bool,
    /// the running check started before the last save
    stale: bool,
    seen: bool,
}

impl Health {
    /// Look again soon (after a save or a fix).
    pub fn changed(&mut self) {
        self.at = None;
        self.announce = true;
        self.stale = self.pending.is_some();
    }
}

/// Called from the app's tick.
pub fn tick(app: &mut App) {
    if let Some(rx) = &app.health.pending {
        match rx.try_recv() {
            Ok(issues) => {
                app.health.pending = None;
                if std::mem::take(&mut app.health.stale) {
                    return;
                }
                let new = issues
                    .iter()
                    .find(|i| !app.health.issues.contains(i))
                    .map(|i| i.text.clone());
                let announce = std::mem::take(&mut app.health.announce) && app.health.seen;
                app.health.issues = issues;
                app.health.seen = true;
                if announce && let Some(t) = new {
                    app.say(format!("{t}  (press ! to see and fix)"), false);
                }
            }
            Err(mpsc::TryRecvError::Disconnected) => app.health.pending = None,
            Err(mpsc::TryRecvError::Empty) => {}
        }
        return;
    }
    // while something is being applied, half-done states are not problems
    if app.busy.is_none() && app.health.at.is_none_or(|t| t.elapsed() >= EVERY) {
        app.health.at = Some(Instant::now());
        let (h, cfg) = (app.home.clone(), app.cfg.clone());
        let (tx, rx) = mpsc::channel();
        app.health.pending = Some(rx);
        std::thread::spawn(move || {
            let _ = tx.send(check::warnings(&h, &cfg));
        });
    }
}

pub fn open(app: &mut App) {
    app.health.at = None;
    app.modal = Modal::Health(0);
}

pub fn key(app: &mut App, sel: usize, k: KeyEvent) {
    let n = app.health.issues.len();
    let sel = sel.min(n.saturating_sub(1));
    match k.code {
        KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('!') => {}
        KeyCode::Down | KeyCode::Char('j') => {
            app.modal = Modal::Health((sel + 1).min(n.saturating_sub(1)));
        }
        KeyCode::Up | KeyCode::Char('k') => app.modal = Modal::Health(sel.saturating_sub(1)),
        KeyCode::Char('c') => {
            let (h, cfg) = (app.home.clone(), app.cfg.clone());
            app.spawn_job("checking every site, one link at a time", move || {
                Job::Checked(check::doctor(&h, &cfg).1)
            });
        }
        KeyCode::Enter => {
            let Some(fix) = app.health.issues.get(sel).and_then(|i| i.fix.clone()) else {
                app.modal = Modal::Health(sel);
                return;
            };
            if app.busy.is_some() {
                app.say("busy, wait for the current task", false);
                return;
            }
            if fix == check::Fix::InstallService {
                return crate::updates::install_service(app);
            }
            if let Err(e) = check::apply(&mut app.cfg, &fix) {
                app.say(format!("{e:#}"), false);
                return;
            }
            app.save();
            app.health.issues.remove(sel);
            app.modal = Modal::Health(sel);
            let (h, cfg) = (app.home.clone(), app.cfg.clone());
            app.spawn("fixing", move || check::after(&h, &cfg, &fix));
        }
        _ => app.modal = Modal::Health(sel),
    }
}

pub fn draw(app: &App, f: &mut Frame, area: Rect, sel: usize) {
    let issues = &app.health.issues;
    let sel = sel.min(issues.len().saturating_sub(1));
    let w = 90.min(area.width);
    let text_w = w.saturating_sub(8).max(20) as usize;
    let mut lines: Vec<Line> = vec![Line::raw("")];
    let mut first_of_sel = 0;
    if issues.is_empty() {
        lines.push(Line::from(Span::styled(
            if app.health.seen {
                "  ✓ nothing looks wrong in the settings"
            } else {
                "  looking…"
            },
            bold(good()),
        )));
        lines.push(Line::from(Span::styled(
            "  Press c to test each site from its name to the app.",
            dim(),
        )));
    }
    for (i, is) in issues.iter().enumerate() {
        let on = i == sel;
        if on {
            first_of_sel = lines.len();
        }
        for (n, part) in wrap(&is.text, text_w).into_iter().enumerate() {
            lines.push(Line::from(vec![
                Span::styled(
                    if n > 0 {
                        "     "
                    } else if on {
                        " ▌ ! "
                    } else {
                        "   ! "
                    },
                    bold(warn()),
                ),
                Span::styled(part, if on { bold(text()) } else { Style::default() }),
            ]));
        }
        if let Some(fix) = &is.fix {
            lines.push(Line::from(Span::styled(
                format!(
                    "     {} {}",
                    if on { "Enter:" } else { "fix:" },
                    fix.label()
                ),
                if on { bold(accent()) } else { dim() },
            )));
        }
    }
    let h = (lines.len() as u16 + 4).min(area.height);
    let r = Rect {
        x: area.x + (area.width - w) / 2,
        y: area.y + (area.height - h) / 2,
        width: w,
        height: h,
    };
    f.render_widget(Clear, r);
    let room = h.saturating_sub(4) as usize;
    let scroll = (first_of_sel + 3).saturating_sub(room) as u16;
    let block = panel("Health", true);
    let inner = block.inner(r);
    f.render_widget(block, r);
    let body = Rect {
        height: inner.height.saturating_sub(1),
        ..inner
    };
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((scroll, 0)),
        body,
    );
    f.render_widget(
        Paragraph::new(hints(&[
            ("↑/↓", "choose"),
            ("Enter", "fix"),
            ("c", "test every site"),
            ("Esc", "close"),
        ])),
        Rect {
            y: inner.y + inner.height.saturating_sub(1),
            height: 1.min(inner.height),
            ..inner
        },
    );
}

fn wrap(s: &str, w: usize) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    for word in s.split_whitespace() {
        match out.last_mut() {
            Some(l) if l.chars().count() + 1 + word.chars().count() <= w => {
                l.push(' ');
                l.push_str(word);
            }
            _ => out.push(word.to_string()),
        }
    }
    out
}

use ratatui::style::Style;
