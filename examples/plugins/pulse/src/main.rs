//! Live graphs of processor and network. An example of a plugin that draws everything itself, with
//! ratatui.

use bastion_plugin::{
    draw::Theme,
    ratatui::{
        layout::{Constraint, Layout, Rect},
        prelude::{Buffer, Widget},
        style::{Color, Style},
        symbols::Marker,
        text::Line,
        widgets::{Axis, Block, BorderType, Chart, Dataset, GraphType},
    },
    *,
};

const KEEP: usize = 300;

#[derive(Default)]
struct Pulse {
    /// busy and total time of all processors at the last look
    cpu: Option<(u64, u64)>,
    /// bytes in and out, and when
    net: Option<(u64, u64, std::time::Duration)>,
    load: Vec<f64>,
    down: Vec<f64>,
    up: Vec<f64>,
    paused: bool,
}

fn cpu(stat: &str) -> Option<(u64, u64)> {
    let n: Vec<u64> = stat
        .lines()
        .next()?
        .split_whitespace()
        .skip(1)
        .take(8)
        .filter_map(|x| x.parse().ok())
        .collect();
    let total: u64 = n.iter().sum();
    Some((total - n.get(3)? - n.get(4)?, total))
}

fn net(dev: &str) -> (u64, u64) {
    dev.lines()
        .filter_map(|l| l.split_once(':'))
        .filter(|(n, _)| {
            !["lo", "veth", "br-", "docker"]
                .iter()
                .any(|p| n.trim().starts_with(p))
        })
        .fold((0, 0), |(i, o), (_, v)| {
            let n: Vec<u64> = v
                .split_whitespace()
                .filter_map(|x| x.parse().ok())
                .collect();
            (
                i + n.first().copied().unwrap_or(0),
                o + n.get(8).copied().unwrap_or(0),
            )
        })
}

fn keep(v: &mut Vec<f64>, x: f64) {
    v.push(x);
    if v.len() > KEEP {
        v.remove(0);
    }
}

impl Pulse {
    fn sample(&mut self) {
        if let Some(now) = host::read("/proc/stat").ok().and_then(|s| cpu(&s)) {
            if let Some(old) = self.cpu.replace(now)
                && now.1 > old.1
            {
                let used = now.0.saturating_sub(old.0) as f64 / (now.1 - old.1) as f64;
                keep(&mut self.load, used * 100.0);
            }
        }
        // the machine's own clock, with fractions of a second
        let up = host::read("/proc/uptime").ok().and_then(|s| {
            let s = s.split_whitespace().next()?.parse().ok()?;
            Some(std::time::Duration::from_secs_f64(s))
        });
        if let (Some(t), Ok(s)) = (up, host::read("/proc/net/dev")) {
            let (i, o) = net(&s);
            if let Some((oi, oo, ot)) = self.net.replace((i, o, t)) {
                let dt = t.saturating_sub(ot).as_secs_f64().max(0.1);
                keep(&mut self.down, i.saturating_sub(oi) as f64 / dt / 1024.0);
                keep(&mut self.up, o.saturating_sub(oo) as f64 / dt / 1024.0);
            }
        }
    }
}

fn graph(
    b: &mut Buffer,
    r: Rect,
    t: &Theme,
    title: &str,
    max: f64,
    unit: &str,
    lines: &[(&str, &[f64], Color)],
) {
    let points: Vec<Vec<(f64, f64)>> = lines
        .iter()
        .map(|(_, v, _)| {
            let from = KEEP - v.len();
            v.iter()
                .enumerate()
                .map(|(i, y)| ((from + i) as f64, *y))
                .collect()
        })
        .collect();
    let sets = lines
        .iter()
        .zip(&points)
        .map(|((name, _, c), p)| {
            Dataset::default()
                .name(Line::from(name.to_string()))
                .marker(Marker::Braille)
                .graph_type(GraphType::Line)
                .style(Style::new().fg(*c))
                .data(p)
        })
        .collect();
    let dim = Style::new().fg(t.dim);
    Chart::new(sets)
        .block(
            Block::bordered()
                .border_type(BorderType::Rounded)
                .border_style(Style::new().fg(t.border))
                .title(Line::styled(
                    format!(" {title} "),
                    Style::new().fg(t.accent).bold(),
                )),
        )
        .x_axis(Axis::default().bounds([0.0, KEEP as f64]).style(dim))
        .y_axis(
            Axis::default()
                .bounds([0.0, max])
                .labels(["0".to_string(), format!("{max:.0}{unit}")])
                .style(dim),
        )
        .render(r, b);
}

impl Plugin for Pulse {
    fn start(&mut self) {
        self.sample();
    }
    fn tick(&mut self) {
        if !self.paused {
            self.sample();
        }
    }
    fn key(&mut self, key: &str, _: &Ui) {
        if key == "space" {
            self.paused = !self.paused;
        }
    }
    fn view(&mut self, ui: &Ui) -> View {
        let t = Theme::now();
        let last = |v: &[f64]| v.last().copied().unwrap_or(0.0);
        draw::view(ui, |b, r| {
            let [a, c] = Layout::vertical([Constraint::Fill(1); 2]).areas(r);
            graph(
                b,
                a,
                &t,
                &format!("Processor {:.0}%", last(&self.load)),
                100.0,
                "%",
                &[("busy", &self.load, t.accent)],
            );
            let top = self
                .down
                .iter()
                .chain(&self.up)
                .fold(10.0, |a: f64, x| a.max(*x));
            graph(
                b,
                c,
                &t,
                &format!(
                    "Network ↓ {:.0} ↑ {:.0} KiB/s",
                    last(&self.down),
                    last(&self.up)
                ),
                top * 1.1,
                "",
                &[("in", &self.down, t.good), ("out", &self.up, t.accent2)],
            );
        })
        .hint("space", if self.paused { "go on" } else { "pause" })
    }
}

plugin!(
    Pulse,
    r#"{
        "id": "pulse", "name": "Pulse", "icon": "∿", "version": "0.1.0", "api": 1,
        "author": "ZexCloud",
        "about": "live graphs of the processor and the network",
        "permissions": ["read:/proc/stat", "read:/proc/uptime", "read:/proc/net/dev"],
        "refresh": 1
    }"#
);

#[cfg(test)]
mod tests {
    #[test]
    fn reads_the_kernels_numbers() {
        assert_eq!(super::cpu("cpu  10 0 5 80 5 0 0 0 0 0\n"), Some((15, 100)));
        let d = "Inter-| x\n face |bytes\n    lo: 9 0 0 0 0 0 0 0 9 0\n  eth0: 100 0 0 0 0 0 0 0 50 0\n";
        assert_eq!(super::net(d), (100, 50));
    }
}
