//! `u` on the Ports tab: let Bastion open the served ports on the home router (UPnP).

use super::*;
use bastion_core::router::{self, State};
use ratatui::widgets::{Clear, Wrap};

pub fn open(app: &mut App) {
    app.modal = Modal::Router(0);
    check(app);
}

/// Look (or repair, when it is switched on) off the UI thread.
fn check(app: &mut App) {
    if app.busy.is_some() {
        return;
    }
    let (h, on) = (app.home.clone(), app.cfg.router.on());
    app.spawn("asking the router", move || {
        let st = if on {
            router::sync(&h)?
        } else {
            router::look(&h)?
        };
        Ok(if st.found {
            format!("router checked: {}", st.model)
        } else {
            format!("router: {}", st.message)
        })
    });
}

pub fn key(app: &mut App, sel: usize, k: KeyEvent) {
    let wants = router::wanted(&app.home, &app.cfg);
    let sel = sel.min(wants.len().saturating_sub(1));
    app.modal = Modal::Router(sel);
    match k.code {
        KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('u') => app.modal = Modal::None,
        KeyCode::Down | KeyCode::Char('j') => {
            app.modal = Modal::Router((sel + 1).min(wants.len().saturating_sub(1)))
        }
        KeyCode::Up | KeyCode::Char('k') => app.modal = Modal::Router(sel.saturating_sub(1)),
        KeyCode::Char('r') => check(app),
        KeyCode::Char('a') | KeyCode::Enter | KeyCode::Char(' ') if app.busy.is_some() => {
            app.say("busy, try again in a moment", false)
        }
        KeyCode::Char('a') | KeyCode::Enter => {
            let on = !app.cfg.router.on();
            app.cfg.router.auto = Some(on);
            apply(app);
        }
        KeyCode::Char(' ') => {
            let Some(w) = wants.get(sel) else { return };
            match router::set_port(&mut app.cfg, &app.home, &w.key(), !w.on) {
                Ok(()) => apply(app),
                Err(e) => app.say(format!("{e:#}"), false),
            }
        }
        _ => {}
    }
}

fn apply(app: &mut App) {
    app.save();
    let (h, on) = (app.home.clone(), app.cfg.router.on());
    app.spawn("setting up the router", move || {
        let st = router::sync(&h)?;
        if on {
            bastion_core::daemon::start(&h)?;
        }
        if let Some(p) = router::problems(&st, on).into_iter().next() {
            bail!("{p}");
        }
        Ok(if on {
            "the router forwards these ports here; Bastion keeps it that way".into()
        } else {
            "saved: Bastion has no forwards on the router".to_string()
        })
    });
}

/// The line on the Ports tab.
pub fn summary(app: &App, st: &State) -> Line<'static> {
    let (t, c) = if !app.cfg.router.on() {
        (
            " Router: not looked after. Press u to let Bastion open the ports on it (UPnP).".into(),
            dim_c(),
        )
    } else if st.checked == 0 {
        (" Router: not asked yet (u)".into(), dim_c())
    } else if let Some(p) = router::problems(st, true).into_iter().next() {
        (format!(" ✗ {p}  (u)"), bad())
    } else {
        let v: Vec<&str> = st.rows.iter().map(|r| r.key.as_str()).collect();
        (
            if v.is_empty() {
                " Router: automatic, nothing to forward yet   (u)".into()
            } else {
                format!(" Router: ✓ forwards {} here   (u)", v.join(", "))
            },
            good(),
        )
    };
    Line::from(Span::styled(t, Style::default().fg(c)))
}

pub fn draw(app: &App, f: &mut Frame, area: Rect, sel: usize) {
    let st = router::load_state(&app.home);
    let on = app.cfg.router.on();
    let wants = router::wanted(&app.home, &app.cfg);
    let mut l: Vec<Line> = vec![
        Line::raw(""),
        Line::from(vec![
            Span::raw("  Router (UPnP): "),
            if on {
                pill("● automatic", good())
            } else {
                pill("○ off", dim_c())
            },
            Span::styled(
                if on {
                    "   a switches it off and removes the forwards"
                } else {
                    "   a switches it on"
                },
                dim(),
            ),
        ]),
        Line::from(Span::styled(
            "  Visitors arrive at your router first. Forwarding sends them on to this machine.",
            dim(),
        )),
        Line::from(Span::styled(
            if app.cfg.stalwart.ready() && !app.cfg.stalwart.mail {
                "  This list fills itself with every port in use. Mail ports appear once mail is on (F3, m)."
            } else {
                "  This list fills itself with every port in use; there is nothing to add by hand."
            },
            dim(),
        )),
        Line::raw(""),
    ];
    if app.busy.is_some() {
        l.push(Line::from(Span::styled("  asking the router…", dim())));
    } else if st.found {
        l.push(Line::from(vec![
            Span::styled(format!("  {}", st.model), bold(text())),
            Span::styled(
                format!(
                    " · internet address {} · this machine {}",
                    st.external, st.lan
                ),
                dim(),
            ),
        ]));
    }
    if !st.message.is_empty() {
        l.push(Line::from(Span::styled(
            format!("  ✗ {}", st.message),
            Style::default().fg(bad()),
        )));
    }
    if let Some(m) = st.unreachable() {
        l.push(Line::from(Span::styled(
            format!("  ✗ {m}"),
            Style::default().fg(bad()),
        )));
    }
    l.push(Line::raw(""));
    if wants.is_empty() {
        l.push(Line::from(Span::styled(
            "  Nothing is served yet. Add a site or port on the Ports tab first.",
            dim(),
        )));
    }
    for (i, w) in wants.iter().enumerate() {
        let r = st.rows.iter().find(|r| r.key == w.key());
        let (what, c) = match r {
            _ if !w.on => ("– left alone".to_string(), dim_c()),
            Some(r) if r.ok => (format!("✓ {}", r.text), good()),
            Some(r) if on => (format!("✗ {}", r.text), bad()),
            Some(r) => (format!("○ {}", r.text), warn()),
            None => ("not asked yet".into(), dim_c()),
        };
        l.push(Line::from(vec![
            Span::styled(if i == sel { " ▌ " } else { "   " }, bold(accent())),
            Span::styled(
                format!("{:<10} {:<14} ", w.key(), w.name),
                if i == sel {
                    bold(text())
                } else {
                    Style::default()
                },
            ),
            Span::styled(what, Style::default().fg(c)),
        ]));
    }
    let note = router::v6_note(&st);
    if !note.is_empty() {
        l.push(Line::raw(""));
        l.push(Line::from(Span::styled(format!("  {note}"), dim())));
    }
    let w = 96.min(area.width);
    let inner_w = w.saturating_sub(2).max(1) as usize;
    let tall: usize = l.iter().map(|x| x.width().div_ceil(inner_w).max(1)).sum();
    // one spare line, as wrapping at words can need more than counting letters says
    let h = (tall as u16 + 5).min(area.height);
    let r = Rect {
        x: area.x + (area.width - w) / 2,
        y: area.y + (area.height - h) / 2,
        width: w,
        height: h,
    };
    f.render_widget(Clear, r);
    let block = panel("Router", true);
    let inner = block.inner(r);
    f.render_widget(block, r);
    f.render_widget(
        Paragraph::new(l).wrap(Wrap { trim: false }),
        Rect {
            height: inner.height.saturating_sub(1),
            ..inner
        },
    );
    f.render_widget(
        Paragraph::new(hints(&[
            ("a", if on { "switch off" } else { "switch on" }),
            ("↑/↓", "choose"),
            ("Space", "port on/off"),
            ("r", "check now"),
            ("Esc", "close"),
        ])),
        Rect {
            y: inner.y + inner.height.saturating_sub(1),
            height: 1.min(inner.height),
            ..inner
        },
    );
}
