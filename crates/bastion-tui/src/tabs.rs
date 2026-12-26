//! A row of tabs. When there is not enough room for all of them it moves along with the chosen one.

use crate::theme::*;
use ratatui::{
    Frame,
    layout::Rect,
    style::{Modifier, Style},
    text::{Line, Span},
    widgets::Paragraph,
};

/// The tabs that fit in `width`, with the chosen one among them: first and one after the last.
/// Every tab takes its width and one more for the line after it; an arrow at an end takes 2.
fn window(widths: &[usize], sel: usize, width: usize) -> (usize, usize) {
    let n = widths.len();
    let need = |a: usize, b: usize| {
        widths[a..b].iter().sum::<usize>()
            + (b - a).saturating_sub(1)
            + if a > 0 { 2 } else { 0 }
            + if b < n { 2 } else { 0 }
    };
    if n == 0 || need(0, n) <= width {
        return (0, n);
    }
    let (mut a, mut b) = (sel, sel + 1);
    // one more on each side in turn, so that what comes next is in sight
    loop {
        let before = (a, b);
        if b < n && need(a, b + 1) <= width {
            b += 1;
        }
        if a > 0 && need(a - 1, b) <= width {
            a -= 1;
        }
        if (a, b) == before {
            return (a, b);
        }
    }
}

pub fn draw(f: &mut Frame, r: Rect, titles: &[String], sel: usize) {
    if titles.is_empty() || r.height == 0 {
        return;
    }
    let sel = sel.min(titles.len() - 1);
    let widths: Vec<usize> = titles.iter().map(|t| Span::raw(t).width() + 2).collect();
    let (a, b) = window(&widths, sel, r.width as usize);
    let arrow = |s: &'static str| Span::styled(s, bold(accent()));
    let mut l = vec![];
    if a > 0 {
        l.push(arrow("‹ "));
    }
    for (i, t) in titles.iter().enumerate().take(b).skip(a) {
        if i > a {
            l.push(Span::styled("│", Style::default().fg(border())));
        }
        let style = if i == sel {
            bold(accent()).add_modifier(Modifier::UNDERLINED)
        } else {
            dim()
        };
        l.push(Span::styled(format!(" {t} "), style));
    }
    if b < titles.len() {
        l.push(arrow(" ›"));
    }
    f.render_widget(Paragraph::new(Line::from(l)), Rect { height: 1, ..r });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_chosen_tab_is_always_in_sight() {
        let w = [10, 7, 12, 10, 11, 10, 12, 6, 7, 7];
        assert_eq!(window(&w, 0, 200), (0, 10));
        for width in 12..110 {
            for sel in 0..w.len() {
                let (a, b) = window(&w, sel, width);
                assert!(a <= sel && sel < b, "{width} {sel}: {a}..{b}");
                let used = w[a..b].iter().sum::<usize>() + b - a - 1;
                let arrows = 2 * usize::from(a > 0) + 2 * usize::from(b < w.len());
                assert!(used + arrows <= width || b - a == 1, "{width} {sel}");
            }
        }
        // the next one is shown when there is room for it
        assert_eq!(window(&w, 9, 40), (6, 10));
        assert_eq!(window(&[], 0, 5), (0, 0));
    }
}
