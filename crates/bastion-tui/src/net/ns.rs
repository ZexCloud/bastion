use super::*;
use crate::form::Field;
use bastion_core::nameserver::{RType, Rec, Zone};
use ratatui::widgets::{Cell, List, ListItem, Row, Table};

fn cur(app: &App) -> Option<usize> {
    app.sel_zone
        .selected()
        .filter(|i| *i < app.cfg.nameserver.zones.len())
}

pub fn draw(app: &mut App, f: &mut Frame, r: Rect) {
    let rows = Layout::vertical([
        Constraint::Length(5),
        Constraint::Min(5),
        Constraint::Length(7),
    ])
    .split(r);
    let extra = vec![Span::styled(
        format!("   answers on :{}", app.cfg.nameserver.listen_port),
        dim(),
    )];
    f.render_widget(svc_card(app, Service::Hickory, extra), rows[0]);

    let cols = Layout::horizontal([Constraint::Length(28), Constraint::Min(30)]).split(rows[1]);
    let items: Vec<ListItem> = app
        .cfg
        .nameserver
        .zones
        .iter()
        .enumerate()
        .map(|(i, z)| {
            let on = Some(i) == app.sel_zone.selected();
            ListItem::new(Line::from(vec![
                Span::styled(format!(" {} ", z.name), bold(text())),
                Span::styled(format!("{}", z.records.len()), dim()),
            ]))
            .style(if on { selected() } else { Style::default() })
        })
        .collect();
    f.render_widget(
        List::new(items).block(panel("Zones   n new · [ ] pick", false)),
        cols[0],
    );

    match cur(app) {
        None => f.render_widget(
            Paragraph::new(vec![
                Line::raw(""),
                Line::from(Span::styled(
                    "  Not serving any domain yet. Press n to add a zone.",
                    bold(text()),
                )),
                Line::from(Span::styled(
                    "  Bastion writes the zone file, bumps the serial on every change and restarts the server for you.",
                    dim(),
                )),
            ])
            .block(panel("Records", true)),
            cols[1],
        ),
        Some(zi) => {
            let z = &app.cfg.nameserver.zones[zi];
            let head = Row::new(["Name", "Type", "Value", "TTL"].map(|h| Cell::from(h).style(dim())));
            let body: Vec<Row> = z
                .records
                .iter()
                .map(|r| {
                    Row::new(vec![
                        Cell::from(r.name.clone()).style(bold(text())),
                        Cell::from(r.rtype.as_str()).style(Style::default().fg(accent2())),
                        Cell::from(r.value.clone()).style(Style::default().fg(accent())),
                        Cell::from(if r.ttl == 0 { "default".to_string() } else { r.ttl.to_string() }).style(dim()),
                    ])
                })
                .collect();
            let title = format!(
                "{}   serial {} · NS {}   a add · e edit · d delete · D delete zone",
                z.name, z.serial, z.primary_ns
            );
            f.render_stateful_widget(
                Table::new(
                    body,
                    [
                        Constraint::Length(16),
                        Constraint::Length(7),
                        Constraint::Min(20),
                        Constraint::Length(9),
                    ],
                )
                .header(head)
                .row_highlight_style(selected())
                .block(panel(title, true)),
                cols[1],
                &mut app.sel_rec,
            );
        }
    }
    let _ = rows[2];
    log_panel(app, Service::Hickory, rows[2], f);
}

pub fn key(app: &mut App, k: KeyEvent) {
    let nz = app.cfg.nameserver.zones.len();
    match k.code {
        KeyCode::Char(']') => {
            if nz > 0 {
                app.sel_zone.select(Some((cur(app).unwrap_or(0) + 1) % nz));
                app.sel_rec.select(Some(0));
            }
            return;
        }
        KeyCode::Char('[') => {
            if nz > 0 {
                app.sel_zone
                    .select(Some((cur(app).unwrap_or(0) + nz - 1) % nz));
                app.sel_rec.select(Some(0));
            }
            return;
        }
        KeyCode::Char('n') => {
            app.modal = Modal::Form(
                FormId::NsZone,
                Form::new(
                    "New zone",
                    vec![
                        Field::text(
                            "Domain",
                            "",
                            "the domain this server answers for, e.g. example.org",
                        ),
                        Field::text(
                            "Name server",
                            "",
                            "this server's own name, default ns1.<domain>",
                        ),
                        Field::text("Admin email", "", "contact, default hostmaster@<domain>"),
                    ],
                ),
            );
            return;
        }
        KeyCode::Char('s') => {
            svc_toggle(app, Service::Hickory);
            return;
        }
        KeyCode::Char('i') => {
            svc_install(app, Service::Hickory, Source::Release);
            return;
        }
        KeyCode::Char('I') => {
            svc_install(app, Service::Hickory, Source::Git);
            return;
        }
        KeyCode::Char('p') => {
            app.modal = Modal::Form(
                FormId::NsSettings,
                Form::new(
                    "DNS server settings",
                    vec![Field::text(
                        "Port",
                        app.cfg.nameserver.listen_port.to_string(),
                        "UDP+TCP port, 53 for a real name server (needs root or CAP_NET_BIND_SERVICE)",
                    )],
                ),
            );
            return;
        }
        _ => {}
    }
    let Some(zi) = cur(app) else { return };
    let nr = app.cfg.nameserver.zones[zi].records.len();
    if nav(&mut app.sel_rec, nr, k) {
        return;
    }
    let rec = app.sel_rec.selected().filter(|r| *r < nr);
    match k.code {
        KeyCode::Char('a') => open_record_form(app, zi, None),
        KeyCode::Char('e') | KeyCode::Enter => {
            if let Some(r) = rec {
                open_record_form(app, zi, Some(r))
            }
        }
        KeyCode::Char('d') => {
            if let Some(r) = rec {
                let z = &app.cfg.nameserver.zones[zi];
                app.modal = Modal::Confirm(
                    format!(
                        "Delete {} {}?",
                        z.records[r].rtype.as_str(),
                        z.records[r].name
                    ),
                    Action::DeleteRecord(zi, r),
                );
            }
        }
        KeyCode::Char('D') => {
            app.modal = Modal::Confirm(
                format!(
                    "Delete zone '{}' and all its records?",
                    app.cfg.nameserver.zones[zi].name
                ),
                Action::DeleteZone(zi),
            )
        }
        _ => {}
    }
}

fn open_record_form(app: &mut App, zi: usize, idx: Option<usize>) {
    let r = idx.map(|i| app.cfg.nameserver.zones[zi].records[i].clone());
    app.modal = Modal::Form(
        FormId::NsRecord(zi, idx),
        Form::new(
            if idx.is_some() {
                "Edit record"
            } else {
                "New record"
            },
            vec![
                Field::text(
                    "Name",
                    r.as_ref().map(|r| r.name.clone()).unwrap_or_default(),
                    "empty or @ = the domain itself, or a label like www, mail",
                ),
                Field::choice(
                    "Type",
                    &RType::ALL.map(|t| t.as_str()),
                    r.as_ref().map_or("A", |r| r.rtype.as_str()),
                    "A/AAAA address · CNAME alias · MX mail · TXT text · NS · SRV · CAA",
                ),
                Field::text(
                    "Value",
                    r.as_ref().map(|r| r.value.clone()).unwrap_or_default(),
                    "A 203.0.113.7 · MX 10 mail.example.org · TXT v=spf1 mx -all · CNAME host",
                ),
                Field::text(
                    "TTL",
                    r.as_ref()
                        .map(|r| r.ttl.to_string())
                        .unwrap_or_else(|| "0".into()),
                    "seconds; 0 uses the zone default",
                ),
            ],
        ),
    );
}

pub fn submit_zone(app: &mut App, f: &mut Form) -> Result<()> {
    need(!f.get(0).is_empty(), "domain is required")?;
    let mut z = Zone::new(f.get(0), f.get(1), f.get(2));
    z.validate()?;
    need(
        !app.cfg.nameserver.zones.iter().any(|x| x.name == z.name),
        "that zone already exists",
    )?;
    z.bump_serial();
    app.cfg.nameserver.zones.push(z);
    app.sel_zone
        .select(Some(app.cfg.nameserver.zones.len() - 1));
    app.sel_rec.select(Some(0));
    applied(app);
    Ok(())
}

pub fn submit_record(app: &mut App, zi: usize, idx: Option<usize>, f: &mut Form) -> Result<()> {
    let rec = Rec {
        name: if f.get(0).is_empty() {
            "@".to_string()
        } else {
            f.get(0).to_string()
        },
        rtype: RType::parse(f.get(1)).unwrap_or(RType::A),
        value: f.get(2).to_string(),
        ttl: f
            .get(3)
            .parse()
            .map_err(|_| anyhow::anyhow!("TTL must be a number"))?,
    };
    rec.validate()?;
    let z = &mut app.cfg.nameserver.zones[zi];
    match idx {
        Some(i) => z.records[i] = rec,
        None => {
            z.records.push(rec);
            app.sel_rec.select(Some(z.records.len() - 1));
        }
    }
    z.bump_serial();
    applied(app);
    Ok(())
}

pub fn submit_settings(app: &mut App, f: &mut Form) -> Result<()> {
    app.cfg.nameserver.listen_port = f
        .get(0)
        .parse()
        .map_err(|_| anyhow::anyhow!("port must be a number"))?;
    applied(app);
    Ok(())
}

/// Persist, regenerate zone files + named.toml; hickory is restarted if running.
pub fn applied(app: &mut App) {
    app.save();
    let running = matches!(Service::Hickory.status(&app.home), Status::Running(_));
    match Service::Hickory.reload(&app.home, &app.cfg) {
        Ok(()) => app.say(
            if running {
                "saved · DNS server restarted with the new zones"
            } else {
                "saved · press s to start the DNS server"
            },
            true,
        ),
        Err(e) => app.say(format!("saved, but not applied: {e:#}"), false),
    }
}
