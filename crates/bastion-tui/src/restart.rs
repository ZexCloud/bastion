//! `R`: restart everything at once, or what is ticked.

use crate::{
    app::{App, Modal},
    theme::*,
};
use bastion_core::restart::{self, Item};
use ratatui::{
    Frame,
    crossterm::event::{KeyCode, KeyEvent},
    layout::Rect,
    style::Style,
    text::{Line, Span},
};
use std::sync::{Arc, Mutex};

#[derive(Clone, Default)]
enum State {
    #[default]
    Waiting,
    Now,
    Done,
    Failed(String),
}

#[derive(Default)]
pub struct Restart {
    /// `None` = this dashboard itself
    items: Vec<(Option<Item>, bool)>,
    /// of the ticked ones; empty = not begun
    states: Arc<Mutex<Vec<State>>>,
    /// open the dashboard again when all went well
    reopen: bool,
}

/// An update put another file in our place.
fn outdated() -> bool {
    std::fs::read_link("/proc/self/exe").is_ok_and(|p| p.to_string_lossy().ends_with(" (deleted)"))
        && bastion_core::selfupdate::own_exe().is_ok_and(|p| p.is_file())
}

pub fn open(app: &mut App) {
    // one that is still at it is shown again
    if !going(app) {
        let mut items: Vec<_> = restart::items(&app.home, &app.cfg)
            .into_iter()
            .map(|i| (Some(i), true))
            .collect();
        if outdated() {
            items.push((None, true));
        }
        app.restart = Restart {
            items,
            ..Default::default()
        };
    }
    app.modal = Modal::Restart(0);
}

fn states(app: &App) -> Vec<State> {
    app.restart
        .states
        .lock()
        .map(|s| s.clone())
        .unwrap_or_default()
}

fn going(app: &App) -> bool {
    states(app)
        .iter()
        .any(|s| matches!(s, State::Waiting | State::Now))
}

pub fn tick(app: &mut App) {
    if app.restart.reopen && !going(app) && app.busy.is_none() {
        app.restart.reopen = false;
        if states(app).iter().all(|s| matches!(s, State::Done)) {
            app.reopen = true;
            app.quit = true;
        }
    }
}

pub fn key(app: &mut App, sel: usize, k: KeyEvent) {
    let n = app.restart.items.len();
    let begun = !states(app).is_empty();
    let sel = match k.code {
        KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('R') => return,
        KeyCode::Enter if begun && !going(app) => return,
        KeyCode::Down | KeyCode::Char('j') => (sel + 1).min(n.saturating_sub(1)),
        KeyCode::Up | KeyCode::Char('k') => sel.saturating_sub(1),
        KeyCode::Char(' ') if !begun => {
            if let Some(i) = app.restart.items.get_mut(sel) {
                i.1 = !i.1;
            }
            sel
        }
        KeyCode::Char('a') if !begun => {
            let on = app.restart.items.iter().any(|i| !i.1);
            app.restart.items.iter_mut().for_each(|i| i.1 = on);
            sel
        }
        KeyCode::Char('y') | KeyCode::Enter if !begun => {
            begin(app);
            0
        }
        _ => sel,
    };
    if !app.quit {
        app.modal = Modal::Restart(sel);
    }
}

fn begin(app: &mut App) {
    if app.busy.is_some() {
        return app.say("busy, wait for the current task", false);
    }
    app.restart.items.retain(|i| i.1);
    let items: Vec<Item> = app
        .restart
        .items
        .iter()
        .filter_map(|i| i.0.clone())
        .collect();
    let me = app.restart.items.iter().any(|i| i.0.is_none());
    if items.is_empty() {
        if me {
            app.reopen = true;
            app.quit = true;
        }
        return;
    }
    app.restart.reopen = me;
    let st = app.restart.states.clone();
    if let Ok(mut s) = st.lock() {
        *s = vec![State::Waiting; items.len()];
    }
    let (h, cfg) = (app.home.clone(), app.cfg.clone());
    app.spawn("restarting everything", move || {
        let mut bad = vec![];
        restart::run(&h, &cfg, &items, &mut |i, r| {
            let new = match r {
                None => State::Now,
                Some(Ok(())) => State::Done,
                Some(Err(e)) => {
                    bad.push(i.title());
                    State::Failed(format!("{e:#}"))
                }
            };
            if let (Some(at), Ok(mut s)) = (items.iter().position(|x| x == i), st.lock()) {
                s[at] = new;
            }
        });
        anyhow::ensure!(
            bad.is_empty(),
            "did not start again: {} (R shows why)",
            bad.join(", ")
        );
        Ok(match items.len() {
            1 => format!("{} restarted", items[0].title()),
            n => format!("all {n} restarted"),
        })
    });
}

pub fn draw(app: &App, f: &mut Frame, area: Rect, sel: usize) {
    let st = states(app);
    let begun = !st.is_empty();
    let items = &app.restart.items;
    let mut l = vec![Line::raw("")];
    if items.is_empty() {
        l.push(Line::raw("   nothing is running that could be restarted"));
    }
    let room = area.height.saturating_sub(10).max(3) as usize;
    let sel = sel.min(items.len().saturating_sub(1));
    // follow the one whose turn it is
    let at = st
        .iter()
        .position(|s| matches!(s, State::Now))
        .unwrap_or(sel);
    let from = (at + 1).saturating_sub(room);
    for (n, (i, on)) in items.iter().enumerate().skip(from).take(room) {
        let (mark, c, why) = match st.get(n) {
            None if begun => ("◌", dim_c(), None),
            None if *on => ("■", accent(), None),
            None => ("□", dim_c(), None),
            Some(State::Waiting) => ("◌", dim_c(), None),
            Some(State::Now) => ("⏳", warn(), None),
            Some(State::Done) => ("✓", good(), None),
            Some(State::Failed(e)) => ("✗", bad(), Some(e)),
        };
        let name = match i {
            Some(i) => i.title(),
            None => "this dashboard, as a newer one is installed (closes what runs under Terminal)"
                .into(),
        };
        let here = n == sel && !begun;
        l.push(Line::from(vec![
            Span::styled(if here { " ▌ " } else { "   " }, bold(accent())),
            Span::styled(format!("{mark:<2} "), Style::new().fg(c)),
            Span::styled(name, if here { bold(text()) } else { Style::new() }),
            Span::styled(
                why.map(|w| format!("  {}", w.lines().next().unwrap_or("")))
                    .unwrap_or_default(),
                Style::new().fg(bad()),
            ),
        ]));
    }
    l.push(Line::raw(""));
    if items.is_empty() {
        l.push(hints(&[("Esc", "close")]));
    } else if !begun {
        l.push(Line::styled(
            " What you stopped stays stopped. Tunnels are not touched: you may be connected through one. Sites are away for a few seconds.",
            dim(),
        ));
        l.push(Line::raw(""));
        l.push(hints(&[
            ("Enter", "restart"),
            ("space", "leave one out"),
            ("a", "all/none"),
            ("Esc", "close"),
        ]));
    } else {
        l.push(hints(&[(
            "Esc",
            if going(app) {
                "close (it goes on)"
            } else {
                "close"
            },
        )]));
    }
    crate::plugins::boxed(f, area, "Restart everything", l, 88);
}
