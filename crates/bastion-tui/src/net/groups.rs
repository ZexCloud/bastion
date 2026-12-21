//! `g` picks which group to look at, `G` puts the selected item into one.

use super::*;
use crate::form::Field;
use bastion_core::groups::{self, Class, Filter};
use ratatui::widgets::{Clear, StatefulWidget};

/// What the tab lists, if that can be grouped.
pub fn class(tab: NetTab) -> Option<Class> {
    Some(match tab {
        NetTab::Ports => Class::Port,
        NetTab::Proxy => Class::App,
        NetTab::L4 => Class::Route,
        NetTab::Wireguard => Class::Tunnel,
        NetTab::Ddns => Class::Ddns,
        NetTab::Certs => Class::Cert,
        _ => return None,
    })
}

fn selection(app: &mut App, c: Class) -> &mut TableState {
    match c {
        Class::Port => &mut app.sel_port,
        Class::App => &mut app.sel_app,
        Class::Route => &mut app.sel_route,
        Class::Ddns => &mut app.sel_ddns,
        Class::Cert => &mut app.sel_cert,
        Class::Tunnel => &mut app.sel_iface,
    }
}

pub fn shown(app: &App, c: Class) -> Vec<usize> {
    groups::shown(&app.cfg, c, &app.filter)
}

/// Never leave the selection on something the filter hides: keys act on the selection.
pub fn reselect(app: &mut App) {
    if let Filter::Group(g) = &app.filter
        && !groups::names(&app.cfg).contains(g)
    {
        app.filter = Filter::All;
    }
    for c in Class::ALL {
        let v = shown(app, c);
        let s = selection(app, c);
        if !s.selected().is_some_and(|i| v.contains(&i)) {
            s.select(v.first().copied());
            if c == Class::Tunnel {
                app.sel_peer.select(Some(0));
            }
        }
    }
}

/// Up/Down among the rows that are shown.
pub fn nav_shown(app: &mut App, c: Class, k: KeyEvent) -> bool {
    let v = shown(app, c);
    let s = selection(app, c);
    let at = s.selected().and_then(|i| v.iter().position(|x| *x == i));
    let mut pos = TableState::default().with_selected(at);
    if !nav(&mut pos, v.len(), k) {
        return false;
    }
    s.select(pos.selected().and_then(|p| v.get(p).copied()));
    true
}

/// Draw a table holding only the shown rows, while the state keeps pointing at the real position.
pub fn table(
    f: &mut Frame,
    t: ratatui::widgets::Table,
    r: Rect,
    s: &mut TableState,
    shown: &[usize],
) {
    let at = s
        .selected()
        .and_then(|i| shown.iter().position(|x| *x == i));
    let mut pos = TableState::default()
        .with_offset(s.offset())
        .with_selected(at);
    StatefulWidget::render(t, r, f.buffer_mut(), &mut pos);
    *s.offset_mut() = pos.offset();
}

/// "nothing in this group" instead of an empty table. True when it was drawn.
pub fn nothing(app: &App, f: &mut Frame, r: Rect, c: Class, title: &str) -> bool {
    if app.filter == Filter::All || !shown(app, c).is_empty() {
        return false;
    }
    f.render_widget(
        Paragraph::new(vec![
            Line::raw(""),
            Line::from(Span::styled(
                format!("  Nothing here for: {}", app.filter.label()),
                bold(text()),
            )),
            Line::from(Span::styled("  Press g to look at something else.", dim())),
        ])
        .block(panel(title.to_string(), true)),
        r,
    );
    true
}

/// The group a new item starts in: the one being looked at.
pub fn default_group(app: &App) -> String {
    match &app.filter {
        Filter::Group(g) => g.clone(),
        _ => String::new(),
    }
}

/// The line under the tabs.
pub fn status_line(app: &App) -> Line<'static> {
    match &app.filter {
        Filter::All => Line::from(Span::styled(
            if groups::names(&app.cfg).is_empty() {
                " G puts the selected item in a group"
            } else {
                " showing everything · g pick a group · G put the selected item in one"
            },
            dim(),
        )),
        f => Line::from(vec![
            Span::styled(format!(" showing only: {}", f.label()), bold(accent2())),
            Span::styled(" · g change", dim()),
        ]),
    }
}

fn choices(app: &App) -> Vec<Filter> {
    [Filter::All, Filter::Ungrouped]
        .into_iter()
        .chain(groups::names(&app.cfg).into_iter().map(Filter::Group))
        .collect()
}

pub fn open(app: &mut App) {
    let at = choices(app).iter().position(|f| *f == app.filter);
    app.modal = Modal::Groups(at.unwrap_or(0));
}

pub fn key_modal(app: &mut App, sel: usize, k: KeyEvent) {
    let v = choices(app);
    let sel = sel.min(v.len() - 1);
    match k.code {
        KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('g') => {}
        KeyCode::Down | KeyCode::Char('j') => app.modal = Modal::Groups((sel + 1).min(v.len() - 1)),
        KeyCode::Up | KeyCode::Char('k') => app.modal = Modal::Groups(sel.saturating_sub(1)),
        KeyCode::Enter => {
            app.filter = v[sel].clone();
            reselect(app);
        }
        KeyCode::Char('r') => {
            if let Filter::Group(g) = &v[sel] {
                app.modal = Modal::Form(
                    FormId::GroupRename(g.clone()),
                    Form::new(
                        "Rename group",
                        vec![Field::text(
                            "Name",
                            g.clone(),
                            "empty = dissolve the group; nothing in it is deleted",
                        )],
                    ),
                );
            } else {
                app.modal = Modal::Groups(sel);
            }
        }
        _ => app.modal = Modal::Groups(sel),
    }
}

pub fn draw_modal(app: &App, f: &mut Frame, area: Rect, sel: usize) {
    let v = choices(app);
    let sel = sel.min(v.len() - 1);
    let w = 84.min(area.width);
    let h = (v.len() as u16 + 6).min(area.height);
    let r = Rect {
        x: area.x + (area.width - w) / 2,
        y: area.y + (area.height - h) / 2,
        width: w,
        height: h,
    };
    f.render_widget(Clear, r);
    let block = panel("Groups · what to show", true);
    let inner = block.inner(r);
    f.render_widget(block, r);
    let rows = Layout::vertical([
        Constraint::Min(1),
        Constraint::Length(2),
        Constraint::Length(1),
    ])
    .split(inner);
    let lines: Vec<Line> = v
        .iter()
        .enumerate()
        .map(|(i, x)| {
            let on = i == sel;
            Line::from(vec![
                Span::styled(if on { " ▌ " } else { "   " }, bold(accent())),
                Span::styled(
                    format!("{:<18} ", x.label()),
                    if on { selected() } else { bold(text()) },
                ),
                Span::styled(groups::summary(&app.cfg, x), dim()),
            ])
        })
        .collect();
    let scroll = (sel + 1).saturating_sub(rows[0].height as usize) as u16;
    f.render_widget(Paragraph::new(lines).scroll((scroll, 0)), rows[0]);
    f.render_widget(
        Paragraph::new(Span::styled(
            " To make a group: select a row on any tab, press G and type a name.",
            dim(),
        )),
        rows[1],
    );
    f.render_widget(
        Paragraph::new(hints(&[
            ("↑/↓", "choose"),
            ("Enter", "show"),
            ("r", "rename/dissolve"),
            ("Esc", "close"),
        ])),
        rows[2],
    );
}

/// The "Group" field used wherever an item is edited.
pub fn field(app: &App, value: &str) -> Field {
    let have = groups::names(&app.cfg);
    let hint = if have.is_empty() {
        "optional: things that belong together, e.g. nextcloud".to_string()
    } else {
        format!("optional; you have: {}", have.join(", "))
    };
    Field::text("Group", value, &hint)
}

pub fn assign(app: &mut App) {
    let Some(c) = class(app.tab) else {
        return app.say(
            "groups work on Ports, HTTP proxy, L4 proxy, WireGuard, DDNS and Certs",
            false,
        );
    };
    let Some(i) = selection(app, c).selected() else {
        return app.say("select something first", false);
    };
    let Some(g) = groups::own(&mut app.cfg, c, i).map(|g| g.clone()) else {
        return app.say("select something first", false);
    };
    let field = field(app, &g);
    app.modal = Modal::Form(
        FormId::Group(c, i),
        Form::new("Put in a group", vec![field]),
    );
}

pub fn submit_assign(app: &mut App, c: Class, i: usize, f: &mut Form) -> Result<()> {
    let name = groups::tidy(&app.cfg, f.get(0));
    if let Some(g) = groups::own(&mut app.cfg, c, i) {
        *g = name.clone();
    }
    app.save();
    app.say(
        if name.is_empty() {
            "taken out of its group".to_string()
        } else {
            format!("now in '{name}'")
        },
        true,
    );
    Ok(())
}

pub fn submit_rename(app: &mut App, old: &str, f: &mut Form) -> Result<()> {
    let new = f.get(0).to_string();
    groups::rename(&mut app.cfg, old, &new);
    if app.filter == Filter::Group(old.into()) {
        app.filter = if new.is_empty() {
            Filter::All
        } else {
            Filter::Group(new)
        };
    }
    app.save();
    Ok(())
}
