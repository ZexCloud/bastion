use crate::theme::*;
use ratatui::{
    Frame,
    crossterm::event::{KeyCode, KeyEvent, KeyModifiers},
    layout::{Constraint, Layout, Rect},
    style::Style,
    text::{Line, Span},
    widgets::{Clear, Paragraph},
};

#[derive(Clone)]
pub enum Kind {
    Text,
    /// Typed like text, shown as dots.
    Secret,
    Choice(Vec<String>),
    Toggle,
}

#[derive(Clone)]
pub struct Field {
    pub label: String,
    pub value: String,
    pub hint: String,
    pub kind: Kind,
}

impl Field {
    pub fn text(label: &str, value: impl Into<String>, hint: &str) -> Self {
        Self {
            label: label.into(),
            value: value.into(),
            hint: hint.into(),
            kind: Kind::Text,
        }
    }
    pub fn secret(label: &str, hint: &str) -> Self {
        Self {
            label: label.into(),
            value: String::new(),
            hint: hint.into(),
            kind: Kind::Secret,
        }
    }
    pub fn choice(label: &str, options: &[&str], current: &str, hint: &str) -> Self {
        Self {
            label: label.into(),
            value: current.into(),
            hint: hint.into(),
            kind: Kind::Choice(options.iter().map(|s| s.to_string()).collect()),
        }
    }
    pub fn toggle(label: &str, on: bool, hint: &str) -> Self {
        Self {
            label: label.into(),
            value: if on { "yes" } else { "no" }.into(),
            hint: hint.into(),
            kind: Kind::Toggle,
        }
    }
}

pub struct Form {
    pub title: String,
    pub fields: Vec<Field>,
    pub focus: usize,
    pub error: String,
}

pub enum Outcome {
    Pending,
    Cancel,
    Submit,
}

impl Form {
    pub fn new(title: &str, fields: Vec<Field>) -> Self {
        Self {
            title: title.into(),
            fields,
            focus: 0,
            error: String::new(),
        }
    }
    pub fn get(&self, i: usize) -> &str {
        self.fields[i].value.trim()
    }
    pub fn yes(&self, i: usize) -> bool {
        self.fields[i].value == "yes"
    }

    pub fn key(&mut self, k: KeyEvent) -> Outcome {
        let n = self.fields.len();
        match k.code {
            KeyCode::Esc => return Outcome::Cancel,
            KeyCode::Enter => return Outcome::Submit,
            KeyCode::Char('s') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                return Outcome::Submit;
            }
            KeyCode::Tab | KeyCode::Down => self.focus = (self.focus + 1) % n,
            KeyCode::BackTab | KeyCode::Up => self.focus = (self.focus + n - 1) % n,
            _ => {
                let f = &mut self.fields[self.focus];
                match (&f.kind, k.code) {
                    (Kind::Text | Kind::Secret, KeyCode::Char(c))
                        if !k.modifiers.contains(KeyModifiers::CONTROL) =>
                    {
                        f.value.push(c)
                    }
                    (Kind::Text | Kind::Secret, KeyCode::Backspace) => {
                        f.value.pop();
                    }
                    (Kind::Text | Kind::Secret, KeyCode::Char('u')) => f.value.clear(),
                    (Kind::Toggle, KeyCode::Char(' ') | KeyCode::Left | KeyCode::Right) => {
                        f.value = if f.value == "yes" {
                            "no".into()
                        } else {
                            "yes".into()
                        }
                    }
                    (Kind::Choice(o), KeyCode::Char(' ') | KeyCode::Right) => {
                        let i = o.iter().position(|x| *x == f.value).unwrap_or(0);
                        f.value = o[(i + 1) % o.len()].clone();
                    }
                    (Kind::Choice(o), KeyCode::Left) => {
                        let i = o.iter().position(|x| *x == f.value).unwrap_or(0);
                        f.value = o[(i + o.len() - 1) % o.len()].clone();
                    }
                    _ => {}
                }
            }
        }
        Outcome::Pending
    }

    pub fn render(&self, f: &mut Frame, screen: Rect) {
        let h = (self.fields.len() as u16 * 2 + 5).min(screen.height);
        let w = 72.min(screen.width);
        let area = Rect {
            x: screen.x + (screen.width - w) / 2,
            y: screen.y + (screen.height.saturating_sub(h)) / 2,
            width: w,
            height: h,
        };
        f.render_widget(Clear, area);
        let block = panel(&self.title, true);
        let inner = block.inner(area);
        f.render_widget(block, area);
        let mut rows = vec![Constraint::Length(2); self.fields.len()];
        rows.push(Constraint::Length(1));
        rows.push(Constraint::Min(1));
        let chunks = Layout::vertical(rows).split(inner);
        for (i, fld) in self.fields.iter().enumerate() {
            let focused = i == self.focus;
            let marker = if focused {
                Span::styled("▌", bold(ACCENT))
            } else {
                Span::raw(" ")
            };
            let shown = match &fld.kind {
                Kind::Text | Kind::Secret => {
                    let mut v = if matches!(fld.kind, Kind::Secret) {
                        "•".repeat(fld.value.chars().count())
                    } else {
                        fld.value.clone()
                    };
                    if focused {
                        v.push('▏');
                    }
                    Span::styled(
                        v,
                        if focused {
                            Style::default().fg(ratatui::style::Color::White)
                        } else {
                            Style::default().fg(TEXT)
                        },
                    )
                }
                Kind::Choice(_) => Span::styled(format!("‹ {} ›", fld.value), bold(ACCENT2)),
                Kind::Toggle => {
                    if fld.value == "yes" {
                        Span::styled("[x] yes", bold(GOOD))
                    } else {
                        Span::styled("[ ] no", dim())
                    }
                }
            };
            let l1 = Line::from(vec![
                marker,
                Span::styled(
                    format!(" {:<14}", fld.label),
                    if focused { bold(ACCENT) } else { dim() },
                ),
                shown,
            ]);
            let l2 = Line::from(Span::styled(
                format!("   {}", fld.hint),
                Style::default().fg(BORDER),
            ));
            f.render_widget(Paragraph::new(vec![l1, l2]), chunks[i]);
        }
        let n = self.fields.len();
        if !self.error.is_empty() {
            f.render_widget(
                Paragraph::new(Span::styled(format!(" ✗ {}", self.error), bold(BAD))),
                chunks[n],
            );
        }
        f.render_widget(
            Paragraph::new(hints(&[
                ("Tab", "next"),
                ("←/→ space", "change"),
                ("Enter", "save"),
                ("Esc", "cancel"),
            ])),
            chunks[n + 1],
        );
    }
}
