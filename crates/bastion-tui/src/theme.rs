use ratatui::{
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders},
};

pub const BG: Color = Color::Rgb(16, 18, 26);
pub const PANEL: Color = Color::Rgb(24, 27, 38);
pub const BORDER: Color = Color::Rgb(58, 64, 88);
pub const TEXT: Color = Color::Rgb(205, 211, 230);
pub const DIM: Color = Color::Rgb(120, 128, 156);
pub const ACCENT: Color = Color::Rgb(102, 217, 232);
pub const ACCENT2: Color = Color::Rgb(180, 142, 255);
pub const GOOD: Color = Color::Rgb(120, 220, 140);
pub const WARN: Color = Color::Rgb(250, 200, 100);
pub const BAD: Color = Color::Rgb(250, 110, 120);
pub const SEL_BG: Color = Color::Rgb(44, 52, 82);

pub fn base() -> Style {
    Style::default().fg(TEXT).bg(BG)
}
pub fn dim() -> Style {
    Style::default().fg(DIM)
}
pub fn bold(c: Color) -> Style {
    Style::default().fg(c).add_modifier(Modifier::BOLD)
}
pub fn selected() -> Style {
    Style::default()
        .bg(SEL_BG)
        .fg(Color::White)
        .add_modifier(Modifier::BOLD)
}

/// A rounded panel with a coloured title.
pub fn panel<'a>(title: impl Into<String>, focused: bool) -> Block<'a> {
    let c = if focused { ACCENT } else { BORDER };
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(c))
        .style(Style::default().bg(PANEL).fg(TEXT))
        .title(Span::styled(
            format!(" {} ", title.into()),
            bold(if focused { ACCENT } else { DIM }),
        ))
}

/// A little coloured status badge like ` ● running `.
pub fn pill(text: &str, c: Color) -> Span<'static> {
    Span::styled(
        format!(" {text} "),
        Style::default()
            .fg(Color::Rgb(14, 16, 22))
            .bg(c)
            .add_modifier(Modifier::BOLD),
    )
}

pub fn key_hint(k: &str, what: &str) -> Vec<Span<'static>> {
    vec![
        Span::styled(
            format!(" {k} "),
            Style::default().fg(Color::Rgb(14, 16, 22)).bg(DIM),
        ),
        Span::styled(format!(" {what}  "), dim()),
    ]
}

pub fn hints(items: &[(&str, &str)]) -> Line<'static> {
    Line::from(
        items
            .iter()
            .flat_map(|(k, w)| key_hint(k, w))
            .collect::<Vec<_>>(),
    )
}

pub fn rate(bps: u64) -> String {
    format!("{}/s", bastion_core::netinfo::human_bytes(bps))
}

pub fn dur(secs: u64) -> String {
    match secs {
        s if s < 60 => format!("{s}s"),
        s if s < 3600 => format!("{}m {}s", s / 60, s % 60),
        s if s < 86400 => format!("{}h {}m", s / 3600, (s % 3600) / 60),
        s => format!("{}d {}h", s / 86400, (s % 86400) / 3600),
    }
}
