//! Draw the section yourself, with ratatui: `draw::view(ui, |frame, theme| ...)`.

use crate::{host, proto::*};
use ratatui::{
    buffer::Buffer,
    layout::Rect,
    style::{Color, Modifier},
};
use std::str::FromStr;

/// The colours of the user's theme.
#[derive(Clone, Copy, Debug)]
pub struct Theme {
    pub text: Color,
    pub strong: Color,
    pub dim: Color,
    pub border: Color,
    pub accent: Color,
    pub accent2: Color,
    pub good: Color,
    pub warn: Color,
    pub bad: Color,
}

impl Theme {
    /// Ask Bastion for them.
    pub fn now() -> Self {
        let i = host::info();
        let c = |n: &str| {
            i.theme
                .iter()
                .find(|t| t.0 == n)
                .and_then(|t| Color::from_str(&t.1).ok())
                .unwrap_or(Color::Reset)
        };
        Self {
            text: c("text"),
            strong: c("strong"),
            dim: c("dim"),
            border: c("border"),
            accent: c("accent"),
            accent2: c("accent2"),
            good: c("good"),
            warn: c("warn"),
            bad: c("bad"),
        }
    }
}

/// A view of whatever `f` draws. There are no tables in it, so the arrow keys come to
/// [`Plugin::key`](crate::Plugin::key).
pub fn view(ui: &Ui, f: impl FnOnce(&mut Buffer, Rect)) -> View {
    let area = Rect::new(0, 0, ui.width.max(1), ui.height.max(1));
    let mut b = Buffer::empty(area);
    f(&mut b, area);
    View {
        blocks: vec![Block::Text {
            lines: lines(&b),
            wrap: false,
        }],
        ..Default::default()
    }
}

fn name(c: Color) -> String {
    match c {
        Color::Reset => String::new(),
        c => c.to_string(),
    }
}

/// The picture as text with colours.
pub fn lines(b: &Buffer) -> Vec<Line> {
    let mut out = vec![];
    for y in b.area.top()..b.area.bottom() {
        let mut row: Vec<Styled> = vec![];
        // the cells a wide character covers are not drawn
        let mut skip = 0;
        for x in b.area.left()..b.area.right() {
            if skip > 0 {
                skip -= 1;
                continue;
            }
            let c = &b[(x, y)];
            let wide = ratatui::text::Span::raw(c.symbol()).width();
            skip = wide.saturating_sub(1);
            let (mut fg, mut bg) = (c.fg, c.bg);
            if c.modifier.contains(Modifier::REVERSED) {
                std::mem::swap(&mut fg, &mut bg);
            }
            let s = Styled {
                text: c.symbol().into(),
                color: name(fg),
                back: name(bg),
                bold: c.modifier.contains(Modifier::BOLD),
                italic: c.modifier.contains(Modifier::ITALIC),
                underline: c.modifier.contains(Modifier::UNDERLINED),
            };
            match row.last_mut() {
                Some(l)
                    if (&l.color, &l.back, l.bold, l.italic, l.underline)
                        == (&s.color, &s.back, s.bold, s.italic, s.underline) =>
                {
                    l.text.push_str(&s.text)
                }
                _ => row.push(s),
            }
        }
        out.push(Line::Spans(row.into_iter().map(Span::Styled).collect()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::{style::Style, widgets::Widget};

    #[test]
    fn a_picture_becomes_coloured_text() {
        let ui = Ui {
            width: 6,
            height: 2,
            ..Default::default()
        };
        let v = view(&ui, |b, a| {
            ratatui::text::Line::raw("日ab").render(a, b);
            b.set_string(3, 0, "b", Style::new().fg(Color::Red).bold());
        });
        let Block::Text { lines, wrap: false } = &v.blocks[0] else {
            panic!()
        };
        assert_eq!(lines.len(), 2);
        let Line::Spans(s) = &lines[0] else { panic!() };
        let text: String = s
            .iter()
            .map(|s| match s {
                Span::Styled(s) => s.text.as_str(),
                Span::Plain(s) => s,
            })
            .collect();
        assert_eq!(text, "日ab  ");
        assert!(s.iter().any(|s| *s == bold("Red", "b")));
    }
}
