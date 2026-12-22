use ratatui::{
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Borders},
};
use std::{collections::BTreeMap, sync::RwLock};

/// Every colour the dashboard uses. Presets below; users can override single colours in
/// bastion.toml (`[ui.colors]`) or from the theme picker.
#[derive(Clone, Copy, Debug)]
pub struct Palette {
    pub bg: Color,
    pub panel: Color,
    pub border: Color,
    pub text: Color,
    pub dim: Color,
    pub accent: Color,
    pub accent2: Color,
    pub good: Color,
    pub warn: Color,
    pub bad: Color,
    pub sel_bg: Color,
    /// emphasised text (focused field, selected row)
    pub strong: Color,
    /// text drawn on top of an accent/status colour (badges)
    pub on_color: Color,
}

pub const COLOR_NAMES: [&str; 13] = [
    "bg", "panel", "border", "text", "dim", "accent", "accent2", "good", "warn", "bad", "sel_bg",
    "strong", "on_color",
];

const fn rgb(r: u8, g: u8, b: u8) -> Color {
    Color::Rgb(r, g, b)
}

impl Palette {
    pub fn get(&self, name: &str) -> Option<Color> {
        Some(match name {
            "bg" => self.bg,
            "panel" => self.panel,
            "border" => self.border,
            "text" => self.text,
            "dim" => self.dim,
            "accent" => self.accent,
            "accent2" => self.accent2,
            "good" => self.good,
            "warn" => self.warn,
            "bad" => self.bad,
            "sel_bg" => self.sel_bg,
            "strong" => self.strong,
            "on_color" => self.on_color,
            _ => return None,
        })
    }
    fn set(&mut self, name: &str, c: Color) {
        match name {
            "bg" => self.bg = c,
            "panel" => self.panel = c,
            "border" => self.border = c,
            "text" => self.text = c,
            "dim" => self.dim = c,
            "accent" => self.accent = c,
            "accent2" => self.accent2 = c,
            "good" => self.good = c,
            "warn" => self.warn = c,
            "bad" => self.bad = c,
            "sel_bg" => self.sel_bg = c,
            "strong" => self.strong = c,
            "on_color" => self.on_color = c,
            _ => {}
        }
    }
}

/// (name, one-line description)
pub const PRESETS: [(&str, &str); 12] = [
    ("dark", "default: deep blue-grey, cyan accents"),
    ("light", "for bright terminals"),
    ("dark-colorblind", "dark, blue/orange instead of green/red"),
    (
        "light-colorblind",
        "light, blue/orange instead of green/red",
    ),
    (
        "dark-ansi",
        "uses your terminal's own 16 colours and background",
    ),
    (
        "light-ansi",
        "your terminal's 16 colours, tuned for light backgrounds",
    ),
    ("nord", "cool arctic palette"),
    ("dracula", "purple and pink on dark"),
    ("gruvbox", "warm retro dark"),
    ("tokyo-night", "indigo night"),
    ("catppuccin", "soft mocha pastels"),
    ("mono", "no colour, just bold and dim"),
];

pub fn preset(name: &str) -> Option<Palette> {
    let dark = Palette {
        bg: rgb(16, 18, 26),
        panel: rgb(24, 27, 38),
        border: rgb(58, 64, 88),
        text: rgb(205, 211, 230),
        dim: rgb(120, 128, 156),
        accent: rgb(102, 217, 232),
        accent2: rgb(180, 142, 255),
        good: rgb(120, 220, 140),
        warn: rgb(250, 200, 100),
        bad: rgb(250, 110, 120),
        sel_bg: rgb(44, 52, 82),
        strong: Color::White,
        on_color: rgb(14, 16, 22),
    };
    let light = Palette {
        bg: rgb(246, 247, 250),
        panel: rgb(255, 255, 255),
        border: rgb(190, 196, 214),
        text: rgb(40, 44, 58),
        dim: rgb(110, 116, 140),
        accent: rgb(0, 122, 150),
        accent2: rgb(118, 72, 208),
        good: rgb(28, 138, 58),
        warn: rgb(176, 112, 0),
        bad: rgb(198, 44, 58),
        sel_bg: rgb(206, 224, 255),
        strong: Color::Black,
        on_color: Color::White,
    };
    Some(match name {
        "dark" => dark,
        "light" => light,
        // Okabe-Ito based: blue and orange stay apart for red/green colour blindness
        "dark-colorblind" => Palette {
            good: rgb(86, 180, 233),
            bad: rgb(255, 140, 60),
            warn: rgb(240, 228, 66),
            accent: rgb(204, 121, 167),
            accent2: rgb(120, 190, 255),
            ..dark
        },
        "light-colorblind" => Palette {
            good: rgb(0, 114, 178),
            bad: rgb(213, 94, 0),
            warn: rgb(150, 120, 0),
            accent: rgb(160, 60, 120),
            accent2: rgb(0, 90, 160),
            ..light
        },
        "dark-ansi" => Palette {
            bg: Color::Reset,
            panel: Color::Reset,
            border: Color::DarkGray,
            text: Color::Reset,
            dim: Color::DarkGray,
            accent: Color::Cyan,
            accent2: Color::Magenta,
            good: Color::Green,
            warn: Color::Yellow,
            bad: Color::Red,
            sel_bg: Color::Blue,
            strong: Color::White,
            on_color: Color::Black,
        },
        "light-ansi" => Palette {
            bg: Color::Reset,
            panel: Color::Reset,
            border: Color::Gray,
            text: Color::Reset,
            dim: Color::DarkGray,
            accent: Color::Blue,
            accent2: Color::Magenta,
            good: Color::Green,
            warn: Color::Yellow,
            bad: Color::Red,
            sel_bg: Color::Cyan,
            strong: Color::Black,
            on_color: Color::White,
        },
        "nord" => Palette {
            bg: rgb(46, 52, 64),
            panel: rgb(59, 66, 82),
            border: rgb(76, 86, 106),
            text: rgb(216, 222, 233),
            dim: rgb(130, 140, 160),
            accent: rgb(136, 192, 208),
            accent2: rgb(180, 142, 173),
            good: rgb(163, 190, 140),
            warn: rgb(235, 203, 139),
            bad: rgb(191, 97, 106),
            sel_bg: rgb(67, 76, 94),
            strong: rgb(236, 239, 244),
            on_color: rgb(46, 52, 64),
        },
        "dracula" => Palette {
            bg: rgb(40, 42, 54),
            panel: rgb(48, 50, 66),
            border: rgb(98, 114, 164),
            text: rgb(248, 248, 242),
            dim: rgb(140, 150, 190),
            accent: rgb(189, 147, 249),
            accent2: rgb(255, 121, 198),
            good: rgb(80, 250, 123),
            warn: rgb(241, 250, 140),
            bad: rgb(255, 85, 85),
            sel_bg: rgb(68, 71, 90),
            strong: Color::White,
            on_color: rgb(40, 42, 54),
        },
        "gruvbox" => Palette {
            bg: rgb(40, 40, 40),
            panel: rgb(50, 48, 47),
            border: rgb(102, 92, 84),
            text: rgb(235, 219, 178),
            dim: rgb(146, 131, 116),
            accent: rgb(250, 189, 47),
            accent2: rgb(211, 134, 155),
            good: rgb(184, 187, 38),
            warn: rgb(254, 128, 25),
            bad: rgb(251, 73, 52),
            sel_bg: rgb(80, 73, 69),
            strong: rgb(251, 241, 199),
            on_color: rgb(40, 40, 40),
        },
        "tokyo-night" => Palette {
            bg: rgb(26, 27, 38),
            panel: rgb(36, 40, 59),
            border: rgb(65, 72, 104),
            text: rgb(192, 202, 245),
            dim: rgb(115, 122, 162),
            accent: rgb(122, 162, 247),
            accent2: rgb(187, 154, 247),
            good: rgb(158, 206, 106),
            warn: rgb(224, 175, 104),
            bad: rgb(247, 118, 142),
            sel_bg: rgb(52, 59, 88),
            strong: rgb(224, 230, 255),
            on_color: rgb(26, 27, 38),
        },
        "catppuccin" => Palette {
            bg: rgb(30, 30, 46),
            panel: rgb(36, 39, 58),
            border: rgb(69, 71, 90),
            text: rgb(205, 214, 244),
            dim: rgb(127, 132, 156),
            accent: rgb(137, 220, 235),
            accent2: rgb(203, 166, 247),
            good: rgb(166, 227, 161),
            warn: rgb(249, 226, 175),
            bad: rgb(243, 139, 168),
            sel_bg: rgb(69, 71, 90),
            strong: rgb(245, 224, 220),
            on_color: rgb(30, 30, 46),
        },
        "mono" => Palette {
            bg: Color::Reset,
            panel: Color::Reset,
            border: Color::DarkGray,
            text: Color::Reset,
            dim: Color::DarkGray,
            accent: Color::Reset,
            accent2: Color::Reset,
            good: Color::Reset,
            warn: Color::Reset,
            bad: Color::Reset,
            sel_bg: Color::DarkGray,
            strong: Color::White,
            on_color: Color::Black,
        },
        _ => return None,
    })
}

pub fn parse_hex(s: &str) -> Option<Color> {
    let h = s.trim().trim_start_matches('#');
    if h.eq_ignore_ascii_case("reset") {
        return Some(Color::Reset);
    }
    if h.len() != 6 || !h.is_ascii() {
        return None;
    }
    let v = u32::from_str_radix(h, 16).ok()?;
    Some(rgb((v >> 16) as u8, (v >> 8) as u8, v as u8))
}

pub fn to_hex(c: Color) -> String {
    match c {
        Color::Rgb(r, g, b) => format!("#{r:02x}{g:02x}{b:02x}"),
        Color::Reset => "reset".into(),
        other => format!("{other}").to_lowercase(),
    }
}

static PAL: RwLock<Palette> = RwLock::new(Palette {
    bg: rgb(16, 18, 26),
    panel: rgb(24, 27, 38),
    border: rgb(58, 64, 88),
    text: rgb(205, 211, 230),
    dim: rgb(120, 128, 156),
    accent: rgb(102, 217, 232),
    accent2: rgb(180, 142, 255),
    good: rgb(120, 220, 140),
    warn: rgb(250, 200, 100),
    bad: rgb(250, 110, 120),
    sel_bg: rgb(44, 52, 82),
    strong: Color::White,
    on_color: rgb(14, 16, 22),
});

fn pal() -> Palette {
    *PAL.read().unwrap_or_else(|e| e.into_inner())
}

/// Make `name` (plus colour overrides) the active theme. Unknown names fall back to "dark"
/// and say so in the error.
pub fn apply(name: &str, overrides: &BTreeMap<String, String>) -> Result<(), String> {
    let mut err = None;
    let mut p = preset(name).unwrap_or_else(|| {
        err = Some(format!("unknown theme '{name}', using dark"));
        preset("dark").unwrap()
    });
    for (k, v) in overrides {
        match (COLOR_NAMES.contains(&k.as_str()), parse_hex(v)) {
            (true, Some(c)) => p.set(k, c),
            _ => err = Some(format!("ignored bad colour override {k} = {v}")),
        }
    }
    *PAL.write().unwrap_or_else(|e| e.into_inner()) = p;
    err.map_or(Ok(()), Err)
}

pub fn current() -> Palette {
    pal()
}

pub fn bg() -> Color {
    pal().bg
}
pub fn panel_bg() -> Color {
    pal().panel
}
pub fn border() -> Color {
    pal().border
}
pub fn text() -> Color {
    pal().text
}
pub fn dim_c() -> Color {
    pal().dim
}
pub fn accent() -> Color {
    pal().accent
}
pub fn accent2() -> Color {
    pal().accent2
}
pub fn good() -> Color {
    pal().good
}
pub fn warn() -> Color {
    pal().warn
}
pub fn bad() -> Color {
    pal().bad
}
pub fn sel_bg() -> Color {
    pal().sel_bg
}
pub fn strong() -> Color {
    pal().strong
}
pub fn on_color() -> Color {
    pal().on_color
}

pub fn base() -> Style {
    Style::default().fg(text()).bg(bg())
}
pub fn dim() -> Style {
    Style::default().fg(dim_c())
}
pub fn bold(c: Color) -> Style {
    Style::default().fg(c).add_modifier(Modifier::BOLD)
}
pub fn selected() -> Style {
    Style::default()
        .bg(sel_bg())
        .fg(strong())
        .add_modifier(Modifier::BOLD)
}

/// A rounded panel with a coloured title.
pub fn panel<'a>(title: impl Into<String>, focused: bool) -> Block<'a> {
    let c = if focused { accent() } else { border() };
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(c))
        .style(Style::default().bg(panel_bg()).fg(text()))
        .title(Span::styled(
            format!(" {} ", title.into()),
            bold(if focused { accent() } else { dim_c() }),
        ))
}

/// A little coloured status badge like ` ● running `.
pub fn pill(text: &str, c: Color) -> Span<'static> {
    Span::styled(
        format!(" {text} "),
        Style::default()
            .fg(on_color())
            .bg(c)
            .add_modifier(Modifier::BOLD),
    )
}

pub fn key_hint(k: &str, what: &str) -> Vec<Span<'static>> {
    vec![
        Span::styled(
            format!(" {k} "),
            Style::default().fg(on_color()).bg(dim_c()),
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

/// The colour for how full something is: fine, moderate (from 60%), high (from 85%).
pub fn level(full: f64) -> Color {
    if full >= 0.85 {
        bad()
    } else if full >= 0.6 {
        warn()
    } else {
        good()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fuller_means_yellow_then_red() {
        assert_eq!([0.0, 0.59].map(level), [good(); 2]);
        assert_eq!([0.6, 0.84].map(level), [warn(); 2]);
        assert_eq!([0.85, 1.0].map(level), [bad(); 2]);
    }
}
