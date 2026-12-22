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
                pill("● running", good()),
                svc.uptime(&app.home).map(dur).unwrap_or_default(),
            ),
            Status::Stopped => (
                pill("○ stopped", bad()),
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
            Service::Girust | Service::Stalwart => String::new(),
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
    // VPNs Bastion did not create (Tailscale, NetBird, ...) count as tunnels too
    let other_up = app
        .tunnels
        .iter()
        .filter(|t| {
            if t.iface.is_empty() {
                t.daemon == Some(true)
            } else {
                app.ifaces.iter().any(|i| i.name == t.iface && i.up)
            }
        })
        .count();
    let total = wg.len() + app.tunnels.len();
    let p = if total == 0 {
        pill("– none", dim_c())
    } else if up + other_up == total {
        pill("● up", good())
    } else if up + other_up > 0 {
        pill("◐ partial", warn())
    } else {
        pill("○ down", bad())
    };
    let mut names: Vec<&str> = app.tunnels.iter().map(|t| t.vendor).collect();
    names.dedup();
    let second = if app.tunnels.is_empty() {
        format!(" {} tunnels · {peers} peers", wg.len())
    } else if wg.is_empty() {
        format!(" {}", names.join(", "))
    } else {
        format!(" {} yours · {}", wg.len(), names.join(", "))
    };
    f.render_widget(
        Paragraph::new(vec![
            Line::from(vec![Span::raw(" "), p]),
            Line::from(Span::styled(second, dim())),
        ])
        .block(panel("WireGuard / VPN", false)),
        cards[3],
    );
    let cur = dns::current_servers();
    f.render_widget(
        Paragraph::new(vec![
            Line::from(Span::styled(
                format!(" {}", cur.first().cloned().unwrap_or("none".into())),
                bold(accent()),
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
    let view = &app.cfg.ui.interfaces;
    let shown: Vec<&bastion_core::netinfo::Iface> = app
        .ifaces
        .iter()
        .filter(|i| bastion_core::filter::visible(i, view, &app.iface_grep))
        .collect();
    let hidden = app.ifaces.len() - shown.len();
    let body: Vec<Row> = shown
        .iter()
        .map(|i| {
            let (rx, tx) = app.rates.get(&i.name).copied().unwrap_or((0, 0));
            let st = if i.up {
                Span::styled("● up", Style::default().fg(good()))
            } else {
                Span::styled("○ down", dim())
            };
            Row::new(vec![
                Cell::from(i.name.clone()).style(bold(text())),
                Cell::from(st),
                Cell::from(i.addrs.first().cloned().unwrap_or_default()),
                Cell::from(rate(rx)).style(Style::default().fg(accent())),
                Cell::from(rate(tx)).style(Style::default().fg(accent2())),
                Cell::from(format!("{} / {}", human_bytes(i.rx), human_bytes(i.tx))).style(dim()),
            ])
        })
        .collect();
    let title = if hidden > 0 {
        format!("Interfaces   f filter · {hidden} hidden")
    } else {
        "Interfaces   f filter".to_string()
    };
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
        .block(panel(title, false)),
        mid[0],
    );

    // aggregate traffic of every non-loopback interface
    let n = app.hist.values().map(|h| h.0.len()).max().unwrap_or(0);
    let mut rxs = vec![0u64; n];
    let mut txs = vec![0u64; n];
    for (name, h) in &app.hist {
        if name == "lo" || !shown.iter().any(|i| &i.name == name) {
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
            .style(Style::default().fg(accent()))
            .block(panel(
                format!("↓ download  {}", rate(*rxs.last().unwrap_or(&0))),
                false,
            )),
        side[0],
    );
    f.render_widget(
        Sparkline::default()
            .data(&b)
            .style(Style::default().fg(accent2()))
            .block(panel(
                format!("↑ upload  {}", rate(*txs.last().unwrap_or(&0))),
                false,
            )),
        side[1],
    );

    // --- listening ports: one line per port, v4 and v6 together
    let pv = &app.cfg.ui.ports;
    let ports = bastion_core::netinfo::group_listeners(&app.listeners, pv.family, pv.exposed_only);
    let head = Row::new(
        ["Port", "Proto", "IP", "Bound to", "Process"].map(|h| Cell::from(h).style(dim())),
    );
    let body: Vec<Row> = ports
        .iter()
        .map(|p| {
            Row::new(vec![
                Cell::from(p.port.to_string()).style(bold(text())),
                Cell::from(p.proto).style(dim()),
                Cell::from(p.stack()).style(dim()),
                Cell::from(p.bound()).style(Style::default().fg(if p.exposed() {
                    warn()
                } else {
                    good()
                })),
                Cell::from(p.process.clone()),
            ])
        })
        .collect();
    let t = Table::new(
        body,
        [
            Constraint::Length(7),
            Constraint::Length(6),
            Constraint::Length(5),
            Constraint::Length(46),
            Constraint::Min(10),
        ],
    )
    .header(head)
    .block(panel(
        format!(
            "Listening ports · {}{}   v IP version · e {}   (amber = reachable from outside)",
            pv.family.label(),
            if pv.exposed_only {
                " · exposed only"
            } else {
                ""
            },
            if pv.exposed_only {
                "show all"
            } else {
                "exposed only"
            },
        ),
        false,
    ));
    f.render_widget(t, rows[2]);
}

pub fn key(app: &mut App, k: KeyEvent) {
    use crate::form::Field;
    match k.code {
        KeyCode::Char('v') => {
            app.cfg.ui.ports.family = app.cfg.ui.ports.family.next();
            app.save();
        }
        KeyCode::Char('e') => {
            app.cfg.ui.ports.exposed_only = !app.cfg.ui.ports.exposed_only;
            app.save();
        }
        KeyCode::Char('f') => {
            let v = &app.cfg.ui.interfaces;
            app.modal = Modal::Form(
                FormId::IfaceFilter,
                Form::new(
                    "Filter interfaces",
                    vec![
                        Field::toggle("Hide lo", v.hide_loopback, "the loopback interface"),
                        Field::toggle("Hide bridges", v.hide_bridges, "br-*, docker0, virbr*"),
                        Field::toggle(
                            "Hide veth",
                            v.hide_veth,
                            "veth* (one per running container)",
                        ),
                        Field::toggle("Hide down", v.hide_down, "interfaces that are not up"),
                        Field::text(
                            "grep",
                            &v.grep,
                            "like `ip -br a | grep ...`:  172\\.   or   -v ^br- | grep -v veth",
                        ),
                    ],
                ),
            );
        }
        _ => {}
    }
}

pub fn submit_filter(app: &mut App, f: &mut Form) -> anyhow::Result<()> {
    let grep = bastion_core::filter::compile(f.get(4)).map_err(|e| anyhow::anyhow!("{e}"))?;
    let v = &mut app.cfg.ui.interfaces;
    v.hide_loopback = f.yes(0);
    v.hide_bridges = f.yes(1);
    v.hide_veth = f.yes(2);
    v.hide_down = f.yes(3);
    v.grep = f.get(4).to_string();
    app.iface_grep = grep;
    app.save();
    Ok(())
}
