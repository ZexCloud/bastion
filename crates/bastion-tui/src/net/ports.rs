use super::*;
use crate::form::Field;
use bastion_core::ports::{self, Expose, Kind, Verdict};
use ratatui::widgets::{Cell, Row, Table};

fn cur(app: &App) -> Option<usize> {
    app.sel_port.selected().filter(|i| *i < app.cfg.ports.len())
}

pub fn draw(app: &mut App, f: &mut Frame, r: Rect) {
    let rows = Layout::vertical([
        Constraint::Length(4),
        Constraint::Min(5),
        Constraint::Length(7),
    ])
    .split(r);
    let plan = ports::plan(&app.home, &app.cfg);
    let open = plan.instances.len();
    f.render_widget(
        Paragraph::new(vec![
            Line::from(vec![
                Span::raw(" "),
                Span::styled(
                    format!(
                        "{} entries · {} sites on the HTTP proxy · {} own port{} · {} shared by name",
                        app.cfg.ports.len(),
                        plan.apps.len(),
                        open,
                        if open == 1 { "" } else { "s" },
                        plan.routes.len()
                    ),
                    bold(text()),
                ),
            ]),
            Line::from(Span::styled(
                " Say what should be reachable; Bastion sets up and runs the proxies for it. Your own routes on the HTTP/L4 tabs are left alone.",
                dim(),
            )),
        ])
        .block(panel("Ports · automatic", true)),
        rows[0],
    );
    let p = &app.cfg.proxy;
    let l4_up = matches!(Service::RpxyL4.status(&app.home), Status::Running(_));
    let rpxy_up = matches!(Service::Rpxy.status(&app.home), Status::Running(_));
    if app.cfg.ports.is_empty() {
        f.render_widget(
            Paragraph::new(vec![
                Line::raw(""),
                Line::from(Span::styled("  Nothing exposed yet. Press a to open a port, e.g.:", bold(text()))),
                Line::from(Span::styled("   web  blog.example.org → 127.0.0.1:2368        (HTTPS automatically when a managed certificate covers the name)", dim())),
                Line::from(Span::styled("   tcp  :2222 → 10.0.0.2:22                         (SSH, its own port)", dim())),
                Line::from(Span::styled("   udp  :51820 → 127.0.0.1:51820                    (WireGuard)", dim())),
                Line::from(Span::styled("   tcp  :443 mail.example.org → 10.0.0.5:993        (shares 443 by server name; needs L4 'In front')", dim())),
            ])
            .block(panel("Open ports   a add", true)),
            rows[1],
        );
    } else {
        let head = Row::new(
            ["Name", "Public", "Type", "Goes to", "State"].map(|h| Cell::from(h).style(dim())),
        );
        let body: Vec<Row> = app
            .cfg
            .ports
            .iter()
            .zip(&plan.verdicts)
            .map(|(e, v)| {
                let public = match v {
                    Verdict::Web { https } => {
                        if *https {
                            format!("{}/{}", p.listen_port, p.listen_port_tls)
                        } else {
                            p.listen_port.to_string()
                        }
                    }
                    Verdict::Shared => format!("{} (by name)", p.listen_port_tls),
                    _ if e.kind == Kind::Web => "-".into(),
                    _ => e.public_port.to_string(),
                };
                let (state, c) = match v {
                    Verdict::Disabled => ("off".to_string(), dim_c()),
                    Verdict::Bad(m) => (format!("✗ {m}"), bad()),
                    Verdict::Web { https } => {
                        let s = if *https { "https" } else { "http only" };
                        if rpxy_up {
                            (format!("● {s}"), good())
                        } else {
                            (format!("○ {s} · stopped (r)"), warn())
                        }
                    }
                    Verdict::Port(n) => {
                        if matches!(ports::instance_status(&app.home, *n), Status::Running(_)) {
                            ("● open".into(), good())
                        } else {
                            ("○ not running (r)".into(), warn())
                        }
                    }
                    Verdict::Shared => {
                        if l4_up {
                            ("● shared".into(), good())
                        } else {
                            ("○ L4 stopped (r)".into(), warn())
                        }
                    }
                };
                let who = if e.kind == Kind::Web || !e.hostname.is_empty() {
                    format!("{} → {}", e.hostname, e.target)
                } else {
                    e.target.clone()
                };
                Row::new(vec![
                    Cell::from(e.name.clone()).style(bold(text())),
                    Cell::from(public).style(Style::default().fg(accent())),
                    Cell::from(e.kind.as_str()).style(Style::default().fg(accent2())),
                    Cell::from(who),
                    Cell::from(state).style(Style::default().fg(c)),
                ])
            })
            .collect();
        f.render_stateful_widget(
            Table::new(
                body,
                [
                    Constraint::Length(14),
                    Constraint::Length(12),
                    Constraint::Length(9),
                    Constraint::Min(30),
                    Constraint::Length(34),
                ],
            )
            .header(head)
            .row_highlight_style(selected())
            .block(panel(
                "Open ports   a add · e edit · d delete · space on/off · r apply now",
                true,
            )),
            rows[1],
            &mut app.sel_port,
        );
    }
    // what the selected entry turned into
    let mut lines = vec![];
    if let Some(i) = cur(app) {
        let e = &app.cfg.ports[i];
        match &plan.verdicts[i] {
            Verdict::Web { https } => {
                lines.push(Line::from(Span::styled(
                    format!(
                        " HTTP proxy site '{}' for {} → {}",
                        e.name, e.hostname, e.target
                    ),
                    Style::default().fg(text()),
                )));
                lines.push(Line::from(Span::styled(
                    if *https {
                        " HTTPS uses a managed certificate (Certificates tab); plain HTTP redirects to it."
                    } else {
                        " No issued certificate covers this name, so it is plain HTTP for now. Add one on the Certificates tab and it switches to HTTPS."
                    },
                    dim(),
                )));
            }
            Verdict::Port(n) => {
                lines.push(Line::from(Span::styled(
                    format!(" its own rpxy-l4 process on port {n}; log:"),
                    Style::default().fg(text()),
                )));
                for l in ports::instance_log(&app.home, *n, 4) {
                    lines.push(Line::from(Span::styled(format!("  {l}"), dim())));
                }
            }
            Verdict::Shared => lines.push(Line::from(Span::styled(
                format!(
                    " an SNI route in the main L4 proxy: TLS for {} on :{} goes to {}",
                    e.hostname, app.cfg.proxy.listen_port_tls, e.target
                ),
                Style::default().fg(text()),
            ))),
            Verdict::Bad(m) => lines.push(Line::from(Span::styled(
                format!(" not applied: {m}"),
                Style::default().fg(bad()),
            ))),
            Verdict::Disabled => lines.push(Line::from(Span::styled(
                " switched off: nothing is generated for it (space turns it on).",
                dim(),
            ))),
        }
    }
    f.render_widget(
        Paragraph::new(lines).block(panel("Selected", false)),
        rows[2],
    );
}

pub fn key(app: &mut App, k: KeyEvent) {
    let n = app.cfg.ports.len();
    if k.code == KeyCode::Char('a') {
        return open_form(app, None);
    }
    if k.code == KeyCode::Char('r') {
        return apply(app, "applied");
    }
    if nav(&mut app.sel_port, n, k) {
        return;
    }
    let Some(i) = cur(app) else { return };
    match k.code {
        KeyCode::Char('e') | KeyCode::Enter => open_form(app, Some(i)),
        KeyCode::Char(' ') => {
            app.cfg.ports[i].enabled = !app.cfg.ports[i].enabled;
            apply(app, "saved");
        }
        KeyCode::Char('d') => {
            app.modal = Modal::Confirm(
                format!(
                    "Close '{}'? (its proxy setup is removed)",
                    app.cfg.ports[i].name
                ),
                Action::DeletePort(i),
            );
        }
        _ => {}
    }
}

fn open_form(app: &mut App, idx: Option<usize>) {
    let e = idx.map(|i| app.cfg.ports[i].clone());
    let e = e.as_ref();
    app.modal = Modal::Form(
        FormId::Port(idx),
        Form::new(
            if idx.is_some() {
                "Edit entry"
            } else {
                "Open a port"
            },
            vec![
                Field::text(
                    "Name",
                    e.map(|e| e.name.clone()).unwrap_or_default(),
                    "short label, e.g. ssh or blog",
                ),
                Field::choice(
                    "Type",
                    &Kind::ALL.map(|k| k.as_str()),
                    e.map_or("web", |e| e.kind.as_str()),
                    "web = a site by name on 80/443 · tcp/udp = a port of its own",
                ),
                Field::text(
                    "Public port",
                    e.filter(|e| e.public_port != 0)
                        .map(|e| e.public_port.to_string())
                        .unwrap_or_default(),
                    "tcp/udp: the port the world connects to (not used for web)",
                ),
                Field::text(
                    "Hostname",
                    e.map(|e| e.hostname.clone()).unwrap_or_default(),
                    "web: the site name · tcp on the HTTPS port: the server name to match · otherwise empty",
                ),
                Field::text(
                    "Goes to",
                    e.map(|e| e.target.clone()).unwrap_or_default(),
                    "host:port of the real service, e.g. 127.0.0.1:2368 or 10.0.0.2:22",
                ),
                Field::toggle(
                    "Enabled",
                    e.is_none_or(|e| e.enabled),
                    "off = kept but not generated",
                ),
            ],
        ),
    );
}

pub fn submit(app: &mut App, idx: Option<usize>, f: &mut Form) -> Result<()> {
    need(!f.get(0).trim().is_empty(), "name is required")?;
    let kind = Kind::parse(f.get(1));
    let port = if f.get(2).trim().is_empty() {
        0
    } else {
        f.get(2)
            .trim()
            .parse::<u16>()
            .map_err(|_| anyhow::anyhow!("the public port must be a number up to 65535"))?
    };
    need(
        kind == Kind::Web || port != 0,
        "tcp/udp entries need a public port",
    )?;
    need(
        kind != Kind::Web || !f.get(3).trim().is_empty(),
        "a web entry needs a hostname",
    )?;
    need(
        f.get(4)
            .trim()
            .rsplit_once(':')
            .is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok()),
        "'Goes to' must look like host:port",
    )?;
    let e = Expose {
        name: f.get(0).trim().into(),
        kind,
        public_port: if kind == Kind::Web { 0 } else { port },
        target: f.get(4).trim().into(),
        hostname: f.get(3).trim().into(),
        enabled: f.yes(5),
    };
    match idx {
        Some(i) => app.cfg.ports[i] = e,
        None => {
            app.cfg.ports.push(e);
            app.sel_port.select(Some(app.cfg.ports.len() - 1));
        }
    }
    apply(app, "saved");
    Ok(())
}

/// Save, then let Bastion start/reload/stop whatever the entries need.
pub fn apply(app: &mut App, word: &str) {
    app.save();
    let (h, cfg) = (app.home.clone(), app.cfg.clone());
    let word = word.to_string();
    app.spawn("applying ports", move || {
        let (ok, lines) = ports::sync(&h, &cfg);
        let text = if lines.is_empty() {
            format!("{word} · nothing to change")
        } else {
            format!("{word} · {}", lines.join(" · "))
        };
        if ok {
            Ok(text)
        } else {
            Err(anyhow::anyhow!(text))
        }
    });
}
