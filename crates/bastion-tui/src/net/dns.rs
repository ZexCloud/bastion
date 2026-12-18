use super::*;
use crate::form::Field;
use bastion_core::dns::{self, Backend, PRESETS};
use ratatui::widgets::{Cell, Row, Table};

pub fn draw(app: &mut App, f: &mut Frame, r: Rect) {
    let rows = Layout::vertical([
        Constraint::Length(7),
        Constraint::Min(5),
        Constraint::Length(6),
    ])
    .split(r);
    let top =
        Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)]).split(rows[0]);
    let cur = dns::current_servers();
    let mut l: Vec<Line> = cur
        .iter()
        .map(|s| {
            Line::from(vec![
                Span::styled(" ● ", Style::default().fg(good())),
                Span::raw(s.clone()),
            ])
        })
        .collect();
    if l.is_empty() {
        l.push(Line::from(Span::styled(
            " nothing configured in /etc/resolv.conf",
            dim(),
        )));
    }
    l.push(Line::from(Span::styled(
        format!(" managed by {}", Backend::detect().label()),
        dim(),
    )));
    f.render_widget(
        Paragraph::new(l).block(panel("In use right now", false)),
        top[0],
    );
    let c = &app.cfg.dns;
    let mut l: Vec<Line> = c
        .servers
        .iter()
        .map(|s| {
            Line::from(vec![
                Span::styled(" ◆ ", Style::default().fg(accent())),
                Span::raw(s.clone()),
            ])
        })
        .collect();
    if l.is_empty() {
        l.push(Line::from(Span::styled(
            " not chosen yet: pick a preset below",
            dim(),
        )));
    }
    l.push(Line::from(vec![
        Span::styled(" DNS-over-TLS ", dim()),
        if c.dot {
            pill("on", good())
        } else {
            pill("off", dim_c())
        },
        Span::styled("  (t toggles; systemd-resolved only)", dim()),
    ]));
    f.render_widget(
        Paragraph::new(l).block(panel(
            "Chosen in Bastion   (a applies to this machine, needs root)",
            true,
        )),
        top[1],
    );

    let head = Row::new(["", "Provider", "Servers", "Notes"].map(|h| Cell::from(h).style(dim())));
    let body: Vec<Row> = PRESETS
        .iter()
        .map(|p| {
            let on = c.preset == p.name;
            Row::new(vec![
                Cell::from(if on { "✓" } else { " " }).style(bold(good())),
                Cell::from(p.name).style(bold(text())),
                Cell::from(p.servers.join("  ")).style(Style::default().fg(accent())),
                Cell::from(p.note).style(dim()),
            ])
        })
        .collect();
    f.render_stateful_widget(
        Table::new(
            body,
            [
                Constraint::Length(2),
                Constraint::Length(20),
                Constraint::Length(46),
                Constraint::Min(10),
            ],
        )
        .header(head)
        .row_highlight_style(selected())
        .block(panel(
            "Resolver for this machine   Enter choose · c custom · t DNS-over-TLS · a apply",
            true,
        )),
        rows[1],
        &mut app.sel_preset,
    );

    f.render_widget(Paragraph::new(vec![
        Line::from(Span::styled(" Name server (authoritative + recursive) is the next goal here.", bold(text()))),
        Line::from(Span::styled(" Plan: hickory-dns, pure Rust. Zones, records, DNSSEC, and per-client resolver rules, edited from this screen.", dim())),
    ]).block(panel("Be a DNS server  ○ planned", false)), rows[2]);
}

pub fn key(app: &mut App, k: KeyEvent) {
    if nav(&mut app.sel_preset, PRESETS.len(), k) {
        return;
    }
    match k.code {
        KeyCode::Enter => {
            if let Some(p) = app.sel_preset.selected().and_then(|i| PRESETS.get(i)) {
                app.cfg.dns.servers = p.servers.iter().map(|s| s.to_string()).collect();
                app.cfg.dns.preset = p.name.into();
                app.save();
                app.say(
                    format!("{} chosen · press a to apply it to this machine", p.name),
                    true,
                );
            }
        }
        KeyCode::Char('t') => {
            app.cfg.dns.dot = !app.cfg.dns.dot;
            app.save();
            app.say(
                format!(
                    "DNS-over-TLS {}",
                    if app.cfg.dns.dot { "on" } else { "off" }
                ),
                true,
            );
        }
        KeyCode::Char('c') => {
            app.modal = Modal::Form(
                FormId::DnsCustom,
                Form::new(
                    "Custom resolvers",
                    vec![Field::text(
                        "Servers",
                        app.cfg.dns.servers.join(", "),
                        "IP addresses, comma separated: 9.9.9.9, 2620:fe::fe",
                    )],
                ),
            )
        }
        KeyCode::Char('a') => match app.cfg.dns.apply(None) {
            Ok(p) => app.say(format!("resolvers written to {p}"), true),
            Err(e) => app.say(format!("{e:#}"), false),
        },
        _ => {}
    }
}

pub fn submit_custom(app: &mut App, f: &mut Form) -> Result<()> {
    let s = csv(f.get(0));
    dns::validate(&s)?;
    app.cfg.dns.servers = s;
    app.cfg.dns.preset = String::new();
    app.save();
    app.say("custom resolvers chosen · press a to apply", true);
    Ok(())
}
