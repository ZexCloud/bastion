//! The Plugins goal (F7), and the sections plugins add after it.

use crate::{
    app::*,
    form::{Field, Form},
    net::{nav, need},
    theme::{self, *},
};
use anyhow::Result;
use bastion_core::plugins::{
    self as core, Candidate, Installed, Manifest, Perm, bucket,
    host::{Theme, Wish},
    live::Live,
};
use bastion_plugin::proto::{self, Block, Event, Ui, View};
use ratatui::{
    Frame,
    buffer::Buffer,
    crossterm::event::{KeyCode, KeyEvent, KeyModifiers},
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{
        Cell, Clear, Paragraph, Row, Sparkline, StatefulWidget, Table, TableState, Widget, Wrap,
    },
};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    str::FromStr,
    sync::mpsc,
    time::Duration,
};

#[derive(Default)]
pub struct Plugs {
    sel: TableState,
    /// by id: what the installed file says about itself, and for which checksum that is
    about: BTreeMap<String, (String, Result<Manifest, String>)>,
    sections: HashMap<String, Section>,
    /// the list as it was, to stay in the same section when it changes
    ids: Vec<String>,
    theme: Theme,
    /// what the buckets have, and those that could not be read
    offers: Vec<bucket::Offer>,
    unread: Vec<String>,
    looking: Option<mpsc::Receiver<(Vec<bucket::Offer>, Vec<String>)>>,
    looked: bool,
}

/// A plugin's section that was opened.
struct Section {
    live: Live,
    /// what it was started with
    with: String,
    wishes: VecDeque<Wish>,
    area: Rect,
    scroll: u16,
    /// the tables on the screen: id and the ids of their rows
    tables: Vec<(String, Vec<String>)>,
    focus: usize,
    states: HashMap<String, TableState>,
}

impl Section {
    fn ui(&self) -> Ui {
        let t = self.tables.get(self.focus);
        Ui {
            width: self.area.width,
            height: self.area.height,
            table: t.map(|t| t.0.clone()).unwrap_or_default(),
            row: t
                .and_then(|(id, rows)| rows.get(self.states.get(id)?.selected()?))
                .cloned()
                .unwrap_or_default(),
        }
    }

    /// Keep the same rows chosen when the tables changed.
    fn learn(&mut self) {
        let mut now = vec![];
        if let Some(v) = &self.live.view {
            tables(&v.blocks, &mut now);
        }
        if now == self.tables {
            return;
        }
        for (id, rows) in &now {
            let st = self.states.entry(id.clone()).or_default();
            let before = st.selected();
            let same = self
                .tables
                .iter()
                .find(|t| t.0 == *id)
                .and_then(|t| t.1.get(before?))
                .and_then(|r| rows.iter().position(|x| x == r));
            st.select(if rows.is_empty() {
                None
            } else {
                Some(same.unwrap_or(before.unwrap_or(0).min(rows.len() - 1)))
            });
        }
        self.focus = self.focus.min(now.len().saturating_sub(1));
        self.tables = now;
    }
}

fn tables(blocks: &[Block], out: &mut Vec<(String, Vec<String>)>) {
    for b in blocks {
        match b {
            Block::Table { id, rows, .. } => {
                out.push((id.clone(), rows.iter().map(|r| r.id.clone()).collect()))
            }
            Block::Panel { blocks, .. } => tables(blocks, out),
            Block::Columns { columns } => columns.iter().for_each(|c| tables(c, out)),
            _ => {}
        }
    }
}

/// Name and icon for the sidebar.
pub fn title(app: &App, i: usize) -> (String, String) {
    let Some(p) = app.cfg.plugins.list.get(i) else {
        return ("◇".into(), "?".into());
    };
    match app.plugs.about.get(&p.name) {
        Some((_, Ok(m))) => (m.icon.clone(), m.name.clone()),
        _ => ("◇".into(), p.name.clone()),
    }
}

fn current(app: &App) -> Option<&Installed> {
    match app.module {
        Module::Plugin(i) => app.cfg.plugins.list.get(i).filter(|p| p.enabled),
        _ => None,
    }
}

/// Is a plugin about to show something new? Then look more often.
pub fn waiting(app: &App) -> bool {
    current(app)
        .and_then(|p| app.plugs.sections.get(&p.name))
        .is_some_and(|s| s.live.busy().is_some_and(|t| t < Duration::from_secs(5)))
}

/// The theme's colours, for plugins that paint with them.
pub fn theme_changed(app: &App) {
    let p = theme::current();
    let v = theme::COLOR_NAMES
        .iter()
        .filter_map(|n| Some((n.to_string(), to_hex(p.get(n)?))))
        .collect();
    if let Ok(mut t) = app.plugs.theme.lock()
        && *t != v
    {
        *t = v;
    }
}

pub fn tick(app: &mut App) {
    theme_changed(app);
    if let Some(r) = app.plugs.looking.as_ref().map(|rx| rx.try_recv()) {
        match r {
            Ok((offers, unread)) => {
                app.plugs.offers = offers;
                app.plugs.unread = unread;
                app.plugs.looking = None;
            }
            Err(mpsc::TryRecvError::Disconnected) => app.plugs.looking = None,
            Err(mpsc::TryRecvError::Empty) => {}
        }
    } else if app.module == Module::Plugins && !app.plugs.looked && !app.cfg.plugins.list.is_empty()
    {
        // is there something newer?
        look(app);
    }
    let ids: Vec<String> = app
        .cfg
        .plugins
        .list
        .iter()
        .map(|p| p.name.clone())
        .collect();
    if ids != app.plugs.ids {
        if let Module::Plugin(i) = app.module {
            let id = app.plugs.ids.get(i);
            app.module = id
                .and_then(|id| ids.iter().position(|x| x == id))
                .map_or(Module::Plugins, Module::Plugin);
        }
        app.plugs.ids = ids;
    }
    if matches!(app.module, Module::Plugin(_)) && current(app).is_none() {
        app.module = Module::Plugins;
    }
    for p in &app.cfg.plugins.list {
        if app
            .plugs
            .about
            .get(&p.name)
            .is_none_or(|(sum, _)| *sum != p.sha256)
        {
            let m = p.manifest(&app.home).map_err(|e| format!("{e:#}"));
            app.plugs
                .about
                .insert(p.name.clone(), (p.sha256.clone(), m));
        }
    }
    let list = &app.cfg.plugins.list;
    app.plugs.sections.retain(|id, s| {
        list.iter()
            .any(|p| p.name == *id && p.enabled && format!("{p:?}") == s.with)
    });
    if let Some(p) = current(app).cloned()
        && !app.plugs.sections.contains_key(&p.name)
    {
        let s = Section {
            live: Live::open(&app.home, &p, app.plugs.theme.clone()),
            with: format!("{p:?}"),
            wishes: VecDeque::new(),
            area: Rect::default(),
            scroll: 0,
            tables: vec![],
            focus: 0,
            states: HashMap::new(),
        };
        app.plugs.sections.insert(p.name, s);
    }
    let here = current(app).map(|p| p.name.clone());
    let free = matches!(app.modal, Modal::None);
    let mut wish = None;
    for (id, s) in &mut app.plugs.sections {
        let shown = here.as_ref() == Some(id);
        // one that is not on the screen is left in peace
        let ui = if shown { s.ui() } else { Ui::default() };
        let new = s.live.poll(&ui);
        s.wishes.extend(new);
        s.wishes.truncate(50);
        s.learn();
        if shown && free && wish.is_none() {
            wish = s.wishes.pop_front().map(|w| (id.clone(), w));
        }
    }
    if let Some((id, w)) = wish {
        grant(app, id, w);
    }
}

fn grant(app: &mut App, id: String, w: Wish) {
    let name = match app.plugs.about.get(&id) {
        Some((_, Ok(m))) => m.name.clone(),
        _ => id.clone(),
    };
    match w {
        Wish::Notify(good, text) => app.say(format!("{name}: {text}"), good),
        // the name in front, so that nobody takes it for a question from Bastion
        Wish::Confirm { id: what, text } => {
            app.modal = Modal::Confirm(
                core::clean(&format!("{name}: {text}"), 130),
                Action::Plugin(id, what),
            )
        }
        Wish::Ask {
            id: what,
            title,
            fields,
        } => {
            let keys = fields.iter().map(|f| f.key.clone()).collect();
            app.modal = Modal::Form(
                FormId::Plugin(id, what, keys),
                Form::new(
                    &core::clean(&format!("{name}: {title}"), 60),
                    fields.iter().map(|f| field(f, &f.default)).collect(),
                ),
            );
        }
        Wish::Terminal(tab, cmd) => {
            app.terms.run(&app.cfg, tab, cmd);
            app.module = Module::Terminal;
        }
    }
}

fn field(f: &proto::Field, value: &str) -> Field {
    let label = core::clean(if f.label.is_empty() { &f.key } else { &f.label }, 14);
    let hint = core::clean(&f.hint, 100);
    match f.kind {
        proto::Kind::Text => Field::text(&label, value, &hint),
        proto::Kind::Secret => Field::secret(&label, &hint),
        proto::Kind::Choice => {
            let c: Vec<&str> = f.choices.iter().map(String::as_str).collect();
            if c.is_empty() {
                return Field::text(&label, value, &hint);
            }
            let v = if c.contains(&value) { value } else { c[0] };
            Field::choice(&label, &c, v, &hint)
        }
        proto::Kind::Toggle => Field::toggle(&label, value == "yes", &hint),
    }
}

/// The answer to a question the plugin asked.
pub fn confirmed(app: &mut App, id: &str, what: String) {
    if let Some(s) = app.plugs.sections.get_mut(id) {
        let ui = s.ui();
        s.live.send(Event::Confirm { id: what, ui });
    }
}

pub fn submit_form(
    app: &mut App,
    id: &str,
    what: &str,
    keys: &[String],
    f: &mut Form,
) -> Result<()> {
    if let Some(s) = app.plugs.sections.get_mut(id) {
        let ui = s.ui();
        let values = keys
            .iter()
            .zip(&f.fields)
            .map(|(k, f)| (k.clone(), f.value.trim().into()))
            .collect::<serde_json::Map<_, _>>()
            .into();
        s.live.send(Event::Form {
            id: what.into(),
            values,
            ui,
        });
    }
    Ok(())
}

// ------------------------------------------------------------------ a plugin's section

fn key_name(k: KeyEvent) -> Option<String> {
    let s = match k.code {
        KeyCode::Char(' ') => "space".into(),
        KeyCode::Char(c) => c.to_string(),
        KeyCode::Enter => "enter".into(),
        KeyCode::Esc => "esc".into(),
        KeyCode::Up => "up".into(),
        KeyCode::Down => "down".into(),
        KeyCode::Left => "left".into(),
        KeyCode::Right => "right".into(),
        KeyCode::Home => "home".into(),
        KeyCode::End => "end".into(),
        KeyCode::PageUp => "pageup".into(),
        KeyCode::PageDown => "pagedown".into(),
        KeyCode::Backspace => "backspace".into(),
        KeyCode::Delete => "delete".into(),
        KeyCode::Insert => "insert".into(),
        _ => return None,
    };
    Some(if k.modifiers.contains(KeyModifiers::CONTROL) {
        format!("ctrl-{s}")
    } else {
        s
    })
}

pub fn key_section(app: &mut App, k: KeyEvent) {
    let Some(id) = current(app).map(|p| p.name.clone()) else {
        return;
    };
    let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
    let failed = app
        .plugs
        .sections
        .get(&id)
        .is_some_and(|s| s.live.failed.is_some());
    if k.code == KeyCode::Char('r') && (ctrl || failed) {
        app.plugs.sections.remove(&id);
        return;
    }
    if failed {
        if k.code == KeyCode::Char('l') {
            show_log(app, &id);
        }
        return;
    }
    let Some(s) = app.plugs.sections.get_mut(&id) else {
        return;
    };
    let (n, plain) = (s.tables.len(), k.modifiers.is_empty());
    if n > 0 && plain {
        match k.code {
            KeyCode::Right if n > 1 => return s.focus = (s.focus + 1) % n,
            KeyCode::Left if n > 1 => return s.focus = (s.focus + n - 1) % n,
            _ => {}
        }
        let (id, rows) = &s.tables[s.focus];
        let st = s.states.entry(id.clone()).or_default();
        let len = rows.len();
        // the plugin hears about it with the next look (`Live::poll`)
        if nav(st, len, k) {
            return;
        }
        let to = match k.code {
            KeyCode::PageDown => (st.selected().unwrap_or(0) + 10).min(len.saturating_sub(1)),
            KeyCode::PageUp => st.selected().unwrap_or(0).saturating_sub(10),
            KeyCode::Home => 0,
            KeyCode::End => len.saturating_sub(1),
            _ => usize::MAX,
        };
        if to != usize::MAX {
            if len > 0 {
                st.select(Some(to));
            }
            return;
        }
    }
    let tall = s
        .live
        .view
        .as_ref()
        .is_some_and(|v| needs(v, s.area.width) > s.area.height);
    if tall && n == 0 {
        match k.code {
            KeyCode::PageDown | KeyCode::Down => return s.scroll = s.scroll.saturating_add(5),
            KeyCode::PageUp | KeyCode::Up => return s.scroll = s.scroll.saturating_sub(5),
            _ => {}
        }
    }
    if let Some(key) = key_name(k) {
        let ui = s.ui();
        s.live.send(Event::Key { key, ui });
    }
}

pub fn draw_section(app: &mut App, f: &mut Frame, r: Rect) {
    let Some(id) = current(app).map(|p| p.name.clone()) else {
        return;
    };
    let [body, foot] = Layout::vertical([Constraint::Min(3), Constraint::Length(1)]).areas(r);
    let note = |f: &mut Frame, lines: Vec<Line>| {
        f.render_widget(
            Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .block(panel(id.clone(), false)),
            body,
        )
    };
    let Some(s) = app.plugs.sections.get_mut(&id) else {
        return note(f, vec![Line::raw("  starting…")]);
    };
    s.area = body;
    if let Some(e) = &s.live.failed {
        note(
            f,
            vec![
                Line::raw(""),
                Line::styled("  ✗ This plugin stopped.", bold(bad())),
                Line::styled(
                    format!("  {}", core::clean(e, 400)),
                    Style::new().fg(text()),
                ),
                Line::raw(""),
                Line::styled("  Nothing else is affected.", dim()),
            ],
        );
        return f.render_widget(hints(&[("r", "start it again"), ("l", "its log")]), foot);
    }
    s.learn();
    let mut keys = vec![];
    match &s.live.view {
        None => note(f, vec![Line::raw("  starting…")]),
        Some(v) => {
            let most = needs(v, body.width).clamp(body.height, body.height.max(2000));
            s.scroll = s.scroll.min(most - body.height);
            let focus = s.tables.get(s.focus).map(|t| t.0.clone());
            let mut p = Paint {
                states: &mut s.states,
                focus: focus.as_deref(),
            };
            if most == body.height {
                p.view(v, body, f.buffer_mut());
            } else {
                // drawn in full on the side, then the visible part is copied
                let all = Rect::new(0, 0, body.width, most);
                let mut b = Buffer::empty(all);
                b.set_style(all, base());
                p.view(v, all, &mut b);
                for y in 0..body.height {
                    for x in 0..body.width {
                        f.buffer_mut()[(body.x + x, body.y + y)] = b[(x, y + s.scroll)].clone();
                    }
                }
                keys.push(("PgUp/PgDn".to_string(), "scroll".to_string()));
            }
            keys.splice(0..0, v.keys.iter().cloned());
        }
    }
    let line = match s.live.busy() {
        Some(t) if t > Duration::from_secs(2) => Line::from(vec![
            Span::styled(format!(" working… {}s  ", t.as_secs()), bold(warn())),
            Span::styled("Ctrl+R starts the plugin again", dim()),
        ]),
        _ => {
            let k: Vec<(&str, &str)> = keys.iter().map(|k| (&*k.0, &*k.1)).collect();
            hints(&k)
        }
    };
    f.render_widget(line, foot);
}

fn color(name: &str) -> Option<Color> {
    Some(match name {
        "" => return None,
        "text" => text(),
        "strong" => strong(),
        "dim" => dim_c(),
        "border" => border(),
        "accent" => accent(),
        "accent2" => accent2(),
        "good" => good(),
        "warn" => warn(),
        "bad" => bad(),
        "panel" => panel_bg(),
        "bg" => bg(),
        c => return Color::from_str(c).ok(),
    })
}

fn line(l: &proto::Line) -> Line<'_> {
    match l {
        proto::Line::Plain(s) => Line::raw(s.as_str()),
        proto::Line::Spans(v) => v
            .iter()
            .map(|s| match s {
                proto::Span::Plain(s) => Span::raw(s.as_str()),
                proto::Span::Styled(s) => {
                    let mut st = Style::default();
                    st.fg = color(&s.color);
                    st.bg = color(&s.back);
                    for (on, m) in [
                        (s.bold, Modifier::BOLD),
                        (s.italic, Modifier::ITALIC),
                        (s.underline, Modifier::UNDERLINED),
                    ] {
                        if on {
                            st = st.add_modifier(m);
                        }
                    }
                    Span::styled(s.text.as_str(), st)
                }
            })
            .collect(),
    }
}

fn paragraph(lines: &[proto::Line], wrap: bool) -> Paragraph<'_> {
    let p = Paragraph::new(lines.iter().map(line).collect::<Vec<_>>());
    if wrap {
        p.wrap(Wrap { trim: false })
    } else {
        p
    }
}

/// How high a block has to be at least, how high it would like to be, and whether it takes more.
fn size(b: &Block, w: u16) -> (u16, u16, bool) {
    let same = |n: u16| (n, n, false);
    match b {
        Block::Text { lines, wrap } => same(if *wrap {
            paragraph(lines, true).line_count(w.max(1)).min(2000) as u16
        } else {
            lines.len().min(2000) as u16
        }),
        Block::Table { rows, head, .. } => {
            let n = (rows.len().clamp(1, 1000) + 2 + usize::from(!head.is_empty())) as u16;
            (n.min(6), n, true)
        }
        Block::Bar { .. } | Block::Space => same(1),
        Block::Chart { title, .. } => same(if title.is_empty() { 3 } else { 5 }),
        Block::Panel { blocks, .. } => {
            let (a, b, c) = sum(blocks, w.saturating_sub(2));
            (a.saturating_add(2), b.saturating_add(2), c)
        }
        Block::Columns { columns } => {
            let w = w / columns.len().max(1) as u16;
            columns
                .iter()
                .map(|c| sum(c, w))
                .fold((0, 0, false), |(a, b, c), (x, y, z)| {
                    (a.max(x), b.max(y), c || z)
                })
        }
    }
}

fn sum(blocks: &[Block], w: u16) -> (u16, u16, bool) {
    blocks
        .iter()
        .map(|b| size(b, w))
        .fold((0, 0, false), |(a, b, c), (x, y, z)| {
            (a.saturating_add(x), b.saturating_add(y), c || z)
        })
}

fn needs(v: &View, w: u16) -> u16 {
    if v.title.is_empty() {
        sum(&v.blocks, w).0
    } else {
        sum(&v.blocks, w.saturating_sub(2)).0.saturating_add(2)
    }
}

/// Share out the height: everybody gets the least they need, then what they would like, and what
/// is left goes to the tables.
fn heights(blocks: &[Block], r: Rect) -> Vec<u16> {
    let want: Vec<_> = blocks.iter().map(|b| size(b, r.width)).collect();
    let mut h: Vec<u16> = want.iter().map(|w| w.0).collect();
    let mut left = r
        .height
        .saturating_sub(h.iter().fold(0u16, |a, b| a.saturating_add(*b)));
    while left > 0 {
        let hungry: Vec<usize> = (0..h.len()).filter(|i| h[*i] < want[*i].1).collect();
        if hungry.is_empty() {
            break;
        }
        for i in hungry {
            if left > 0 {
                h[i] += 1;
                left -= 1;
            }
        }
    }
    let stretch: Vec<usize> = (0..h.len()).filter(|i| want[*i].2).collect();
    for (n, i) in stretch.iter().enumerate() {
        let share = left / (stretch.len() - n) as u16;
        h[*i] += share;
        left -= share;
    }
    h
}

struct Paint<'a> {
    states: &'a mut HashMap<String, TableState>,
    focus: Option<&'a str>,
}

impl Paint<'_> {
    fn view(&mut self, v: &View, r: Rect, b: &mut Buffer) {
        if v.title.is_empty() {
            return self.blocks(&v.blocks, r, b);
        }
        let p = panel(v.title.clone(), false);
        let inner = p.inner(r);
        p.render(r, b);
        self.blocks(&v.blocks, inner, b);
    }

    fn blocks(&mut self, v: &[Block], r: Rect, b: &mut Buffer) {
        let mut y = r.y;
        for (one, h) in v.iter().zip(heights(v, r)) {
            let h = h.min(r.bottom().saturating_sub(y));
            if h == 0 {
                continue;
            }
            self.block(one, Rect { y, height: h, ..r }, b);
            y += h;
        }
    }

    fn block(&mut self, one: &Block, r: Rect, b: &mut Buffer) {
        match one {
            Block::Text { lines, wrap } => paragraph(lines, *wrap).render(r, b),
            Block::Space => {}
            Block::Bar { label, value, note } => {
                let v = if value.is_finite() { *value } else { 0.0 };
                let v = v.clamp(0.0, 1.0);
                let label: String = label.chars().take(16).collect();
                let room = (r.width as usize)
                    .saturating_sub(20 + Span::raw(note.as_str()).width())
                    .clamp(4, 60);
                let full = (v * room as f64).round() as usize;
                Line::from(vec![
                    Span::styled(format!(" {label:<16} "), dim()),
                    Span::styled("█".repeat(full), Style::new().fg(level(v))),
                    Span::styled("░".repeat(room - full), Style::new().fg(border())),
                    Span::styled(format!(" {note}"), Style::new().fg(level(v))),
                ])
                .render(r, b);
            }
            Block::Chart { title, values } => {
                let r = if title.is_empty() {
                    r
                } else {
                    let p = panel(title.clone(), false);
                    let i = p.inner(r);
                    p.render(r, b);
                    i
                };
                let v = &values[values.len().saturating_sub(r.width as usize)..];
                let top = v
                    .iter()
                    .copied()
                    .filter(|x| x.is_finite())
                    .fold(0.0, f64::max);
                let data: Vec<u64> = v
                    .iter()
                    .map(|x| (x.max(0.0) / top.max(f64::MIN_POSITIVE) * 1000.0) as u64)
                    .collect();
                Sparkline::default()
                    .data(data)
                    .max(1000)
                    .style(Style::new().fg(accent()))
                    .render(r, b);
            }
            Block::Panel { title, blocks } => {
                let p = panel(title.clone(), false);
                let i = p.inner(r);
                p.render(r, b);
                self.blocks(blocks, i, b);
            }
            Block::Columns { columns } => {
                let areas = Layout::horizontal(vec![Constraint::Fill(1); columns.len()]).split(r);
                for (c, a) in columns.iter().zip(areas.iter()) {
                    self.blocks(c, *a, b);
                }
            }
            Block::Table {
                id,
                title,
                head,
                rows,
                empty,
            } => self.table(id, title, head, rows, empty, r, b),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn table(
        &mut self,
        id: &str,
        title: &str,
        head: &[String],
        rows: &[proto::Row],
        empty: &str,
        r: Rect,
        b: &mut Buffer,
    ) {
        let on = self.focus == Some(id);
        let frame = panel(title.to_string(), on);
        if rows.is_empty() {
            return Paragraph::new(Line::styled(format!("  {empty}"), dim()))
                .wrap(Wrap { trim: false })
                .block(frame)
                .render(r, b);
        }
        let n = rows
            .iter()
            .map(|r| r.cells.len())
            .chain([head.len()])
            .max()
            .unwrap_or(0);
        // as wide as what is in them; the last column takes the rest
        let widths: Vec<Constraint> = (0..n)
            .map(|i| {
                let w = rows
                    .iter()
                    .filter_map(|r| r.cells.get(i))
                    .map(|c| line(c).width())
                    .chain(head.get(i).map(|h| Span::raw(h.as_str()).width()))
                    .max()
                    .unwrap_or(0) as u16;
                if i + 1 == n {
                    Constraint::Min(w.min(r.width / 3))
                } else {
                    Constraint::Length(w.min(r.width / 2) + 1)
                }
            })
            .collect();
        let body = rows
            .iter()
            .map(|r| Row::new(r.cells.iter().map(|c| Cell::from(line(c)))));
        let mut t = Table::new(body, widths).block(frame);
        if on {
            t = t.row_highlight_style(selected());
        }
        if !head.is_empty() {
            t = t.header(Row::new(
                head.iter().map(|h| Cell::from(h.as_str()).style(dim())),
            ));
        }
        StatefulWidget::render(t, r, b, self.states.entry(id.into()).or_default());
    }
}

// ------------------------------------------------------------------ F7

fn cur(app: &App) -> Option<&Installed> {
    app.cfg.plugins.list.get(app.plugs.sel.selected()?)
}

fn root() -> bool {
    bastion_core::selfupdate::uid() == 0
}

/// Permissions in words; the ones to think about are marked.
fn permissions(p: &[String], new: &[String]) -> Vec<Line<'static>> {
    if p.is_empty() {
        return vec![Line::styled("   · nothing outside its own section", dim())];
    }
    p.iter()
        .map(|s| {
            let (words, big) = match s.parse::<Perm>() {
                Ok(p) => p.words(root()),
                Err(_) => (s.clone(), true),
            };
            let mut l = vec![
                Span::styled(
                    if big { "   ! " } else { "   · " },
                    bold(if big { warn() } else { good() }),
                ),
                Span::styled(words, Style::new().fg(text())),
            ];
            if !new.is_empty() && new.contains(s) {
                l.push(Span::styled("  NEW", bold(warn())));
            }
            Line::from(l)
        })
        .collect()
}

pub fn draw(app: &mut App, f: &mut Frame, r: Rect) {
    let [top, low] = Layout::vertical([Constraint::Min(8), Constraint::Length(13)]).areas(r);
    let title = "Plugins   n get plugins · a from elsewhere · Enter open · e settings · space on/off · u update · d remove · l log";
    let list = &app.cfg.plugins.list;
    if list.is_empty() {
        let l = vec![
            Line::raw(""),
            Line::styled(
                "  Plugins add new sections to Bastion, below this one in the list.",
                bold(text()),
            ),
            Line::raw(""),
            Line::raw(
                "  Press n to choose from the list, or a to add one from GitHub, a web address or a file.",
            ),
            Line::raw(""),
            Line::from(vec![
                Span::raw("  "),
                pill("sandboxed", good()),
                Span::raw("  WebAssembly, written in any language. Can only do what you allow."),
            ]),
            Line::from(vec![
                Span::raw("  "),
                pill("native", warn()),
                Span::raw(
                    "     A normal Rust program. Can do whatever Bastion can: only install what you trust.",
                ),
            ]),
            Line::raw(""),
            Line::styled("  To write your own: bastion plugin new my-plugin", dim()),
        ];
        f.render_widget(
            Paragraph::new(l)
                .wrap(Wrap { trim: false })
                .block(panel(title, true)),
            r,
        );
        return;
    }
    let n = list.len();
    if app.plugs.sel.selected().is_none_or(|i| i >= n) {
        app.plugs.sel.select(Some(0));
    }
    let shown = app.modules();
    let rows: Vec<Row> = list
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let (state, c) = match app.plugs.about.get(&p.name) {
                _ if !p.enabled => ("off".to_string(), dim_c()),
                Some((_, Err(e))) => (format!("✗ {e}"), bad()),
                _ if app
                    .plugs
                    .sections
                    .get(&p.name)
                    .is_some_and(|s| s.live.failed.is_some()) =>
                {
                    ("✗ stopped".into(), bad())
                }
                _ => {
                    let at = shown.iter().position(|m| *m == Module::Plugin(i));
                    match at {
                        Some(k) if k < 12 => (format!("● on, press F{}", k + 1), good()),
                        _ => ("● on".into(), good()),
                    }
                }
            };
            let (icon, name) = self::title(app, i);
            Row::new(vec![
                Cell::from(format!("{icon} {name}")).style(bold(text())),
                match newer(app, p) {
                    Some(v) => Cell::from(format!("↑ {v}: u")).style(Style::new().fg(good())),
                    None => Cell::from(p.version.clone()).style(dim()),
                },
                Cell::from(p.kind.title()).style(Style::new().fg(if p.kind == core::Kind::Wasm {
                    good()
                } else {
                    warn()
                })),
                Cell::from(state).style(Style::new().fg(c)),
            ])
        })
        .collect();
    f.render_stateful_widget(
        Table::new(
            rows,
            [
                Constraint::Length(22),
                Constraint::Length(12),
                Constraint::Length(11),
                Constraint::Min(20),
            ],
        )
        .header(Row::new(
            ["Name", "Version", "Kind", "State"].map(|h| Cell::from(h).style(dim())),
        ))
        .row_highlight_style(selected())
        .block(panel(title, true)),
        top,
        &mut app.plugs.sel,
    );
    let mut l = vec![];
    if let Some(p) = cur(app) {
        if let Some((_, Ok(m))) = app.plugs.about.get(&p.name) {
            l.push(Line::from(vec![
                Span::styled(format!(" {}", m.about), Style::new().fg(text())),
                Span::styled(
                    if m.author.is_empty() {
                        String::new()
                    } else {
                        format!("  by {}", m.author)
                    },
                    dim(),
                ),
            ]));
        }
        l.push(Line::styled(format!(" from {}", p.source), dim()));
        l.push(Line::styled(
            if p.kind == core::Kind::Wasm {
                " It may:"
            } else {
                " Native, so nothing holds it to this list. It says it wants to:"
            },
            bold(accent()),
        ));
        l.extend(permissions(&p.permissions, &[]));
    }
    f.render_widget(
        Paragraph::new(l)
            .wrap(Wrap { trim: false })
            .block(panel("Selected", false)),
        low,
    );
}

pub fn key(app: &mut App, k: KeyEvent) {
    match k.code {
        KeyCode::Char('n') => return open_ready(app),
        KeyCode::Char('a') => {
            app.modal = Modal::Form(
                FormId::PluginAdd,
                Form::new(
                    "Add a plugin",
                    vec![Field::text(
                        "From",
                        "",
                        "owner/name on GitHub · https://…/plugin.wasm · /path/to/file",
                    )],
                ),
            );
            return;
        }
        _ => {}
    }
    let n = app.cfg.plugins.list.len();
    if nav(&mut app.plugs.sel, n, k) {
        return;
    }
    let Some(p) = cur(app).cloned() else { return };
    let i = app.plugs.sel.selected().unwrap_or(0);
    match k.code {
        KeyCode::Enter if p.enabled => app.module = Module::Plugin(i),
        KeyCode::Enter => app.say("it is off: press space to switch it on", false),
        KeyCode::Char('l') => show_log(app, &p.name),
        KeyCode::Char('e') => {
            let Some((_, Ok(m))) = app.plugs.about.get(&p.name) else {
                return app.say("its file cannot be read: u installs it again", false);
            };
            if m.settings.is_empty() {
                return app.say(format!("{} has no settings", m.name), false);
            }
            let fields = m
                .settings
                .iter()
                .map(|s| {
                    let set = p.settings.get(&s.key);
                    let mut f = field(s, set.unwrap_or(&s.default));
                    if s.kind == proto::Kind::Secret && set.is_some() {
                        f.hint = "is set; leave empty to keep it".into();
                    }
                    f
                })
                .collect();
            app.modal = Modal::Form(
                FormId::PluginSettings(p.name.clone()),
                Form::new(&format!("{} settings", m.name), fields),
            );
        }
        _ if app.busy.is_some() => app.say("busy, try again in a moment", false),
        KeyCode::Char(' ') => {
            let h = app.home.clone();
            app.spawn("switching", move || {
                let m = core::switch(&h, &p.name, !p.enabled)?;
                look_after(&h)?;
                Ok(m)
            });
        }
        KeyCode::Char('u') => fetch(app, p.source.clone(), Some(p)),
        KeyCode::Char('d') => {
            app.modal = Modal::Form(
                FormId::RemovePlugin(p.name.clone()),
                Form::new(
                    &format!("Remove {}", p.name),
                    vec![Field::toggle(
                        "Its data too",
                        false,
                        "no = kept, and there again when you add it anew · yes = gone for good",
                    )],
                ),
            )
        }
        _ => {}
    }
}

/// Plugins may have work while the dashboard is closed.
fn look_after(h: &bastion_core::Home) -> Result<()> {
    let cfg = bastion_core::Config::load(h)?;
    if bastion_core::daemon::has_work(&cfg) {
        bastion_core::daemon::start(h)?;
    }
    Ok(())
}

fn show_log(app: &mut App, id: &str) {
    let mut lines = core::tail(&app.home, id, 300);
    if lines.is_empty() {
        lines.push("its log is empty".into());
    }
    app.modal = Modal::Text {
        scroll: (lines.len() as u16).saturating_sub(20),
        title: format!("Log of {id} (↑/↓ scroll, Esc close)"),
        lines,
    };
}

fn fetch(app: &mut App, from: String, old: Option<Installed>) {
    let h = app.home.clone();
    app.spawn_job("fetching the plugin", move || {
        match core::fetch(&h, &from) {
            Err(e) => Job::Failed(format!("{e:#}")),
            Ok(c) => match old {
                Some(o) if o.name != c.manifest.id => Job::Failed(format!(
                    "{from} is now another plugin ({}), so nothing was changed",
                    c.manifest.id
                )),
                Some(o) if o.sha256 == c.sha256 && o.file(&h).is_file() && o.bytes(&h).is_ok() => {
                    Job::Done(format!("{} {} is the newest", o.name, o.version))
                }
                _ => Job::Plugin(Box::new(c)),
            },
        }
    });
}

/// It was fetched: ask, or go ahead when everything was agreed to before.
pub fn fetched(app: &mut App, c: Candidate) {
    if c.must_ask(&app.cfg) {
        app.modal = Modal::PluginAsk(Box::new(c));
    } else {
        install(app, &c);
    }
}

fn install(app: &mut App, c: &Candidate) {
    let id = c.manifest.id.clone();
    match core::install(&app.home, &mut app.cfg, c) {
        Err(e) => app.say(format!("{e:#}"), false),
        Ok(m) => {
            core::old_settings(&app.home, &mut app.cfg, &id);
            app.save();
            app.plugs.sections.remove(&id);
            let i = app.cfg.plugins.list.iter().position(|p| p.name == id);
            app.plugs.sel.select(i);
            app.plugs.about.remove(&id);
            let h = app.home.clone();
            app.spawn("starting the background process", move || {
                look_after(&h)?;
                Ok(format!("{m}: press Enter to open it"))
            });
        }
    }
}

pub fn submit_add(app: &mut App, f: &mut Form) -> Result<()> {
    need(app.busy.is_none(), "busy, try again in a moment")?;
    need(!f.get(0).is_empty(), "say where it is")?;
    fetch(app, f.get(0).to_string(), None);
    Ok(())
}

pub fn submit_settings(app: &mut App, id: &str, f: &mut Form) -> Result<()> {
    let Some((_, Ok(m))) = app.plugs.about.get(id) else {
        return Ok(());
    };
    let Some(p) = app.cfg.plugins.list.iter_mut().find(|p| p.name == id) else {
        return Ok(());
    };
    for (i, s) in m.settings.iter().enumerate().take(f.fields.len()) {
        let v = f.get(i).to_string();
        if s.kind == proto::Kind::Secret && v.is_empty() {
            continue;
        }
        if v == s.default {
            p.settings.remove(&s.key);
        } else {
            p.settings.insert(s.key.clone(), v);
        }
    }
    app.save();
    // a running one is started again with them, see `tick`
    app.say("saved", true);
    Ok(())
}

pub fn submit_remove(app: &mut App, id: &str, f: &mut Form) -> Result<()> {
    need(app.busy.is_none(), "busy, try again in a moment")?;
    let (h, id, data) = (app.home.clone(), id.to_string(), f.yes(0));
    app.plugs.sections.remove(&id);
    app.spawn("removing it", move || {
        core::uninstall(&h, &id, data)?;
        Ok(format!(
            "{id} removed{}",
            if data {
                " with its data"
            } else {
                "; its data is kept"
            }
        ))
    });
    Ok(())
}

/// Read the buckets' lists, on a thread of its own.
fn look(app: &mut App) {
    let (tx, rx) = mpsc::channel();
    let cfg = app.cfg.clone();
    app.plugs.looking = Some(rx);
    app.plugs.looked = true;
    std::thread::spawn(move || tx.send(bucket::offers(&cfg)));
}

fn open_ready(app: &mut App) {
    look(app);
    app.modal = Modal::PluginReady(0);
}

/// A newer version in the bucket it came from.
fn newer<'a>(app: &'a App, p: &Installed) -> Option<&'a str> {
    let o = app.plugs.offers.iter().find(|o| o.source() == p.source)?;
    let v = o.entry.version.as_str();
    bastion_core::selfupdate::is_newer(v, &p.version).then_some(v)
}

pub fn submit_buckets(app: &mut App, f: &mut Form) -> Result<()> {
    let mut v = vec![];
    for s in f.get(0).split([',', ' ']).filter(|s| !s.is_empty()) {
        let b = bucket::tidy(s)?;
        if !v.contains(&b) && b != bucket::OWN {
            v.push(b);
        }
    }
    app.cfg.plugins.buckets = v;
    app.save();
    open_ready(app);
    Ok(())
}

pub fn key_ready(app: &mut App, sel: usize, k: KeyEvent) {
    let n = app.plugs.offers.len();
    match k.code {
        KeyCode::Esc | KeyCode::Char('q') => {}
        KeyCode::Down | KeyCode::Char('j') => {
            app.modal = Modal::PluginReady((sel + 1).min(n.saturating_sub(1)))
        }
        KeyCode::Up | KeyCode::Char('k') => app.modal = Modal::PluginReady(sel.saturating_sub(1)),
        KeyCode::Char('b') => {
            app.modal = Modal::Form(
                FormId::Buckets,
                Form::new(
                    "Buckets: lists of plugins others keep",
                    vec![Field::text(
                        "Besides Bastion's own",
                        app.cfg.plugins.buckets.join(", "),
                        "owner/name on GitHub, several with commas · take one out to forget it",
                    )],
                ),
            )
        }
        KeyCode::Enter if n > 0 => {
            let o = &app.plugs.offers[sel.min(n - 1)];
            if o.entry.file().is_none() {
                let m = format!("{} is not made for this kind of processor", o.entry.name);
                app.modal = Modal::PluginReady(sel);
                return app.say(m, false);
            }
            let from = o.source();
            fetch(app, from, None)
        }
        _ => app.modal = Modal::PluginReady(sel),
    }
}

pub fn boxed(f: &mut Frame, area: Rect, title: &str, l: Vec<Line>, w: u16) {
    let w = w.min(area.width);
    let p = Paragraph::new(l).wrap(Wrap { trim: false });
    let h = (p.line_count(w.saturating_sub(2)) as u16 + 2).min(area.height);
    let r = Rect {
        x: area.x + (area.width - w) / 2,
        y: area.y + (area.height - h) / 2,
        width: w,
        height: h,
    };
    f.render_widget(Clear, r);
    f.render_widget(p.block(panel(title, true)), r);
}

pub fn draw_ready(app: &App, f: &mut Frame, area: Rect, sel: usize) {
    let all = &app.plugs.offers;
    let sel = sel.min(all.len().saturating_sub(1));
    let mut l = vec![Line::raw("")];
    if all.is_empty() {
        l.push(Line::raw(if app.plugs.looking.is_some() {
            "   looking…"
        } else {
            "   there are no plugins in the buckets"
        }));
    }
    let several = !app.cfg.plugins.buckets.is_empty();
    // each takes two lines
    let room = (area.height.saturating_sub(8) as usize / 2).max(1);
    for (i, o) in all
        .iter()
        .enumerate()
        .skip((sel + 1).saturating_sub(room))
        .take(room)
    {
        let (on, e) = (i == sel, &o.entry);
        let have = app
            .cfg
            .plugins
            .get(&e.id)
            .filter(|p| p.source == o.source());
        let (kind, c) = match e.file() {
            Some((core::Kind::Wasm, _)) => ("sandboxed", good()),
            Some((core::Kind::Native, _)) => ("native", warn()),
            None => ("not for this processor", dim_c()),
        };
        l.push(Line::from(vec![
            Span::styled(if on { " ▌ " } else { "   " }, bold(accent())),
            Span::styled(
                format!("{:<19}", e.name),
                if on { bold(text()) } else { Style::new() },
            ),
            Span::styled(format!("{:<9}", e.version), dim()),
            Span::styled(format!("{kind:<10}"), Style::new().fg(c)),
            Span::styled(
                match have {
                    Some(p) if newer(app, p).is_some() => " an update for yours",
                    Some(_) => " ✓ you have it",
                    None => "",
                },
                Style::new().fg(good()),
            ),
            Span::styled(
                if several {
                    format!("  from {}", o.bucket)
                } else {
                    String::new()
                },
                dim(),
            ),
        ]));
        let about: String = e.about.chars().take(84).collect();
        l.push(Line::styled(format!("   {about}"), dim()));
    }
    for e in &app.plugs.unread {
        l.push(Line::styled(format!("   ✗ {e}"), Style::new().fg(bad())));
    }
    l.push(Line::raw(""));
    l.push(hints(&[
        ("↑/↓", "choose"),
        ("Enter", "get it"),
        ("b", "buckets"),
        ("Esc", "close"),
    ]));
    boxed(f, area, "Get plugins", l, 92);
}

pub fn key_ask(app: &mut App, c: Box<Candidate>, k: KeyEvent) {
    match k.code {
        // not Enter: that may still be on its way from the form before
        KeyCode::Char('y') => install(app, &c),
        KeyCode::Char('n') | KeyCode::Esc | KeyCode::Char('q') => {
            app.say("nothing was installed", true)
        }
        _ => app.modal = Modal::PluginAsk(c),
    }
}

pub fn draw_ask(app: &App, f: &mut Frame, area: Rect, c: &Candidate) {
    let m = &c.manifest;
    let had = app.cfg.plugins.get(&m.id);
    let native = c.kind == core::Kind::Native;
    let mut l = vec![
        Line::raw(""),
        Line::from(vec![
            Span::styled(format!(" {} {}", m.icon, m.name), bold(accent())),
            Span::styled(format!(" {}", m.version), dim()),
            Span::styled(
                if m.author.is_empty() {
                    String::new()
                } else {
                    format!("  by {}", m.author)
                },
                dim(),
            ),
        ]),
        Line::raw(format!(" {}", m.about)),
        Line::styled(format!(" from {}", c.source), dim()),
        Line::styled(
            if c.checked {
                " ✓ the file matches the checksum published for it"
            } else if c.source.starts_with('/') {
                " a file on this machine"
            } else {
                " no checksum was published to compare the file with"
            },
            dim(),
        ),
        Line::raw(""),
    ];
    if let Some(o) = had.filter(|o| o.source != c.source) {
        l.push(Line::styled(
            format!(" ! This replaces the plugin from {}", o.source),
            bold(warn()),
        ));
        l.push(Line::raw(""));
    }
    if native {
        l.push(Line::styled(
            format!(
                " ! This is a normal program, not in a sandbox. It can do everything {} can on this machine. Only go on if you trust whoever made it.",
                if root() { "root" } else { "you" }
            ),
            bold(bad()),
        ));
        l.push(Line::raw(""));
        l.push(Line::styled(" It says it wants to:", bold(text())));
    } else {
        l.push(Line::styled(
            " It runs in a sandbox. If you agree, it may:",
            bold(text()),
        ));
    }
    let new = if had.is_some() {
        c.new_permissions(&app.cfg)
    } else {
        vec![]
    };
    l.extend(permissions(&m.permissions, &new));
    if m.background > 0 {
        l.push(Line::styled(
            "   · it also works while the dashboard is closed",
            dim(),
        ));
    }
    l.push(Line::raw(""));
    l.push(hints(&[("y", "install"), ("n", "no")]));
    boxed(f, area, "Install this plugin?", l, 92);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text_of(b: &Buffer) -> String {
        let a = b.area;
        (a.top()..a.bottom())
            .map(|y| {
                (a.left()..a.right())
                    .map(|x| b[(x, y)].symbol())
                    .collect::<String>()
                    + "\n"
            })
            .collect()
    }

    #[test]
    fn a_view_is_drawn_and_tables_take_the_room_that_is_left() {
        let row = |n: &str| proto::Row::new(n, [n.into(), "x".into()]);
        let v = View::new("Title")
            .with(Block::text("one two three four five six"))
            .with(Block::bar("Disk", 0.5, "5/10"))
            .with(Block::Columns {
                columns: vec![
                    vec![Block::table(
                        "a",
                        "A",
                        &["Name"],
                        vec![row("r1"), row("r2")],
                    )],
                    vec![Block::panel("P", vec![Block::text("in it")])],
                ],
            });
        let area = Rect::new(0, 0, 60, 20);
        let mut b = Buffer::empty(area);
        let mut states = HashMap::new();
        Paint {
            states: &mut states,
            focus: Some("a"),
        }
        .view(&v, area, &mut b);
        let s = text_of(&b);
        for t in [
            "Title",
            "one two three",
            "Disk",
            "5/10",
            "Name",
            "r2",
            "in it",
        ] {
            assert!(s.contains(t), "{t} is missing:\n{s}");
        }
        assert_eq!(heights(&v.blocks, Rect::new(0, 0, 58, 18)), [1, 1, 16]);
        assert!(needs(&v, 60) < 12);
        assert!(needs(&v, 10) > needs(&v, 60));
    }

    #[test]
    fn strange_views_do_no_harm() {
        let v = View {
            title: "\x1b[31mred".into(),
            blocks: vec![
                Block::Columns { columns: vec![] },
                Block::bar("a very long label for a bar", f64::NAN, "日".repeat(99)),
                Block::Chart {
                    title: "c".into(),
                    values: vec![f64::INFINITY, -1.0, 2.0],
                },
                Block::table("t", "", &[], vec![proto::Row::default()]),
                Block::text("\x1b[2J\n\r\0"),
            ],
            keys: vec![],
        };
        for (w, h) in [(1, 1), (3, 2), (20, 4), (80, 40)] {
            let area = Rect::new(0, 0, w, h);
            let mut b = Buffer::empty(area);
            Paint {
                states: &mut HashMap::new(),
                focus: None,
            }
            .view(&v, area, &mut b);
            assert!(!text_of(&b).contains('\x1b'));
        }
    }
}
