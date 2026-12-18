use super::*;
use bastion_core::{dns, netinfo::human_bytes};
use ratatui::{
    layout::{Constraint, Layout, Rect},
    widgets::{Cell, Row, Sparkline, Table},
};

pub fn draw(app: &mut App, f: &mut Frame, r: Rect) {
    let rows = Layout::vertical([
        Constraint::Length(5),
        Constraint::Length(9),
        Constraint::Min(5),
    ])
    .split(r);

    // --- service cards
    let cards = Layout::horizontal([Constraint::Ratio(1, 5); 5]).split(rows[0]);
    for (i, svc) in Service::ALL.iter().take(3).enumerate() {
        let st = svc.status(&app.home);
        let (p, d) = match st {
            Status::Running(_) => (
                pill("● running", GOOD),
                svc.uptime(&app.home).map(dur).unwrap_or_default(),
            ),
            Status::Stopped => (
                pill("○ stopped", BAD),
                if svc.binary(&app.home).is_some() {
                    "ready".into()
                } else {
                    "not installed".into()
                },
            ),
        };
        let n = match svc {
            Service::Rpxy => format!("{} sites", app.cfg.proxy.apps.len()),
            Service::RpxyL4 => format!("{} routes", app.cfg.l4.routes.len()),
            Service::Hickory => format!("{} zones", app.cfg.nameserver.zones.len()),
            Service::Girust => String::new(),
        };
        f.render_widget(
            Paragraph::new(vec![
                Line::from(vec![Span::raw(" "), p]),
                Line::from(Span::styled(format!(" {n} · {d}"), dim())),
            ])
            .block(panel(svc.title(), false)),
            cards[i],
        );
    }
    let wg = &app.cfg.wireguard.interfaces;
    let up = wg.iter().filter(|i| i.is_up()).count();
    let peers: usize = wg.iter().map(|i| i.peers.len()).sum();
    let p = if wg.is_empty() {
        pill("– none", DIM)
    } else if up == wg.len() {
        pill("● up", GOOD)
    } else if up > 0 {
        pill("◐ partial", WARN)
    } else {
        pill("○ down", BAD)
    };
    f.render_widget(
        Paragraph::new(vec![
            Line::from(vec![Span::raw(" "), p]),
            Line::from(Span::styled(
                format!(" {} tunnels · {peers} peers", wg.len()),
                dim(),
            )),
        ])
        .block(panel("WireGuard", false)),
        cards[3],
    );
    let cur = dns::current_servers();
    f.render_widget(
        Paragraph::new(vec![
            Line::from(Span::styled(
                format!(" {}", cur.first().cloned().unwrap_or("none".into())),
                bold(ACCENT),
            )),
            Line::from(Span::styled(
                format!(" via {}", dns::Backend::detect().label()),
                dim(),
            )),
        ])
        .block(panel("DNS resolver", false)),
        cards[4],
    );

    // --- traffic + interfaces
    let mid =
        Layout::horizontal([Constraint::Percentage(55), Constraint::Percentage(45)]).split(rows[1]);
    let head = Row::new(
        [
            "Interface",
            "State",
            "Address",
            "↓ in",
            "↑ out",
            "total ↓ / ↑",
        ]
        .map(|h| Cell::from(h).style(dim())),
    );
    let body: Vec<Row> = app
        .ifaces
        .iter()
        .map(|i| {
            let (rx, tx) = app.rates.get(&i.name).copied().unwrap_or((0, 0));
            let st = if i.up {
                Span::styled("● up", Style::default().fg(GOOD))
            } else {
                Span::styled("○ down", dim())
            };
            Row::new(vec![
                Cell::from(i.name.clone()).style(bold(TEXT)),
                Cell::from(st),
                Cell::from(i.addrs.first().cloned().unwrap_or_default()),
                Cell::from(rate(rx)).style(Style::default().fg(ACCENT)),
                Cell::from(rate(tx)).style(Style::default().fg(ACCENT2)),
                Cell::from(format!("{} / {}", human_bytes(i.rx), human_bytes(i.tx))).style(dim()),
            ])
        })
        .collect();
    f.render_widget(
        Table::new(
            body,
            [
                Constraint::Length(12),
                Constraint::Length(7),
                Constraint::Min(14),
                Constraint::Length(11),
                Constraint::Length(11),
                Constraint::Length(18),
            ],
        )
        .header(head)
        .block(panel("Interfaces", false)),
        mid[0],
    );

    // aggregate traffic of every non-loopback interface
    let n = app.hist.values().map(|h| h.0.len()).max().unwrap_or(0);
    let mut rxs = vec![0u64; n];
    let mut txs = vec![0u64; n];
    for (name, h) in &app.hist {
        if name == "lo" {
            continue;
        }
        for (i, v) in h.0.iter().rev().enumerate() {
            if i < n {
                rxs[n - 1 - i] += v;
            }
        }
        for (i, v) in h.1.iter().rev().enumerate() {
            if i < n {
                txs[n - 1 - i] += v;
            }
        }
    }
    let side = Layout::vertical([Constraint::Ratio(1, 2); 2]).split(mid[1]);
    let width = side[0].width.saturating_sub(2) as usize;
    let cut = |v: &Vec<u64>| v[v.len().saturating_sub(width)..].to_vec();
    let (a, b) = (cut(&rxs), cut(&txs));
    f.render_widget(
        Sparkline::default()
            .data(&a)
            .style(Style::default().fg(ACCENT))
            .block(panel(
                format!("↓ download  {}", rate(*rxs.last().unwrap_or(&0))),
                false,
            )),
        side[0],
    );
    f.render_widget(
        Sparkline::default()
            .data(&b)
            .style(Style::default().fg(ACCENT2))
            .block(panel(
                format!("↑ upload  {}", rate(*txs.last().unwrap_or(&0))),
                false,
            )),
        side[1],
    );

    // --- listening ports
    let head =
        Row::new(["Port", "Proto", "Bound to", "Process"].map(|h| Cell::from(h).style(dim())));
    let body: Vec<Row> = app
        .listeners
        .iter()
        .map(|l| {
            let exposed = l.addr.is_unspecified();
            Row::new(vec![
                Cell::from(l.port.to_string()).style(bold(TEXT)),
                Cell::from(l.proto).style(dim()),
                Cell::from(l.addr.to_string()).style(Style::default().fg(if exposed {
                    WARN
                } else {
                    GOOD
                })),
                Cell::from(l.process.clone()),
            ])
        })
        .collect();
    let t = Table::new(
        body,
        [
            Constraint::Length(7),
            Constraint::Length(6),
            Constraint::Length(40),
            Constraint::Min(10),
        ],
    )
    .header(head)
    .block(panel(
        "Listening ports   (amber = reachable from outside, green = local only)",
        false,
    ));
    f.render_widget(t, rows[2]);
}
