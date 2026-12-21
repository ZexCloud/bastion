use super::*;
use crate::form::Field;
use bastion_core::groups::Class;
use bastion_core::l4::{L4Balance, Proto, Route};
use ratatui::widgets::{Cell, Row, Table};

pub fn draw(app: &mut App, f: &mut Frame, r: Rect) {
    let rows = Layout::vertical([
        Constraint::Length(5),
        Constraint::Min(5),
        Constraint::Length(9),
    ])
    .split(r);
    let c = &app.cfg.l4;
    let extra = vec![Span::styled(
        if c.front {
            format!(
                "   IN FRONT: public :{} → HTTP proxy on :{} (no PROXY header)",
                app.cfg.proxy.listen_port_tls, c.rpxy_port
            )
        } else {
            format!(
                "   standalone on :{} (NOT in front of the HTTP proxy: p → In front to take over :{}) · PROXY {}",
                c.listen_port,
                app.cfg.proxy.listen_port_tls,
                if c.send_proxy_protocol { "on" } else { "off" }
            )
        },
        dim(),
    )];
    let pl = bastion_core::ports::plan(&app.home, &app.cfg);
    let mut extra = extra;
    if !pl.routes.is_empty() || !pl.instances.is_empty() {
        extra.push(Span::styled(
            format!(
                " · Ports tab: +{} name route(s), {} extra port(s) with their own process",
                pl.routes.len(),
                pl.instances.len()
            ),
            dim(),
        ));
    }
    f.render_widget(svc_card(app, Service::RpxyL4, extra), rows[0]);

    let head = Row::new(
        ["Route", "Protocol", "Match", "Targets", "Balance"].map(|h| Cell::from(h).style(dim())),
    );
    let vis = groups::shown(app, Class::Route);
    let body: Vec<Row> = vis
        .iter()
        .map(|i| {
            let r = &c.routes[*i];
            let m = if r.server_names.is_empty() {
                "any".to_string()
            } else {
                r.server_names.join(",")
            };
            Row::new(vec![
                Cell::from(r.name.clone()).style(bold(text())),
                Cell::from(format!(
                    "{} {}",
                    r.protocol.as_str(),
                    if r.protocol.is_udp() { "udp" } else { "tcp" }
                ))
                .style(Style::default().fg(accent2())),
                Cell::from(m),
                Cell::from(r.targets.join(", ")),
                Cell::from(r.load_balance.as_str()).style(dim()),
            ])
        })
        .collect();
    let title = format!(
        "Routes ({})   n new · e edit · d delete · p settings · s start/stop · i install",
        c.routes.len()
    );
    if groups::nothing(app, f, rows[1], Class::Route, &title) {
    } else if body.is_empty() {
        f.render_widget(Paragraph::new(vec![
            Line::raw(""),
            Line::from(Span::styled("  One public port, many services. Press n to add a route, e.g.:", bold(text()))),
            Line::from(Span::styled("   ssh → 10.0.0.2:22   ·   wireguard → 127.0.0.1:51820   ·   tls (SNI mail.example.org) → mail server", dim())),
            Line::from(Span::styled("  Traffic that matches no route is dropped, which keeps the port clean.", dim())),
            Line::from(Span::styled("  To make this the public front door (L4 on 443, the HTTP proxy behind it): press p and turn on 'In front'.", dim())),
        ]).block(panel(title, true)), rows[1]);
    } else {
        groups::table(
            f,
            Table::new(
                body,
                [
                    Constraint::Length(14),
                    Constraint::Length(14),
                    Constraint::Length(24),
                    Constraint::Min(20),
                    Constraint::Length(14),
                ],
            )
            .header(head)
            .row_highlight_style(selected())
            .block(panel(title, true)),
            rows[1],
            &mut app.sel_route,
            &vis,
        );
    }
    log_panel(app, Service::RpxyL4, rows[2], f);
}

pub fn key(app: &mut App, k: KeyEvent) {
    let n = app.cfg.l4.routes.len();
    if groups::nav_shown(app, Class::Route, k) {
        return;
    }
    let sel = app.sel_route.selected();
    match k.code {
        KeyCode::Char('n') => open_route_form(app, None),
        KeyCode::Char('e') | KeyCode::Enter => {
            if let Some(i) = sel {
                if i < n {
                    open_route_form(app, Some(i))
                }
            }
        }
        KeyCode::Char('d') => {
            if let Some(i) = sel {
                if i < n {
                    app.modal = Modal::Confirm(
                        format!("Delete route '{}'?", app.cfg.l4.routes[i].name),
                        Action::DeleteRoute(i),
                    );
                }
            }
        }
        KeyCode::Char('s') => svc_toggle(app, Service::RpxyL4),
        KeyCode::Char('i') => svc_install(app, Service::RpxyL4, Source::Release),
        KeyCode::Char('I') => svc_install(app, Service::RpxyL4, Source::Git),
        KeyCode::Char('p') => {
            let c = &app.cfg.l4;
            app.modal = Modal::Form(
                FormId::L4Settings,
                Form::new(
                    "L4 proxy settings",
                    vec![
                        Field::text(
                            "Listen port",
                            c.listen_port.to_string(),
                            "the single public port everything arrives on",
                        ),
                        Field::toggle(
                            "In front",
                            c.front,
                            "L4 takes the public HTTPS port (443) and passes the rest to the HTTP proxy; routes here can claim SSH, mail, etc. on it",
                        ),
                        Field::text(
                            "HTTP proxy port",
                            c.rpxy_port.to_string(),
                            "only for 'in front': where the HTTP proxy listens for HTTPS on this machine",
                        ),
                        Field::toggle(
                            "PROXY proto",
                            c.send_proxy_protocol,
                            "tell backends (e.g. the HTTP proxy) the real client IP; backend must expect it",
                        ),
                    ],
                ),
            );
        }
        _ => {}
    }
}

fn open_route_form(app: &mut App, idx: Option<usize>) {
    let r = idx.map(|i| app.cfg.l4.routes[i].clone());
    app.modal = Modal::Form(
        FormId::Route(idx),
        Form::new(
            if idx.is_some() {
                "Edit route"
            } else {
                "New route"
            },
            vec![
                Field::text(
                    "Name",
                    r.as_ref().map(|r| r.name.clone()).unwrap_or_default(),
                    "short label, e.g. ssh",
                ),
                Field::choice(
                    "Protocol",
                    &Proto::ALL.map(|p| p.as_str()),
                    r.as_ref().map_or("tls", |r| r.protocol.as_str()),
                    "what the incoming traffic looks like",
                ),
                Field::text(
                    "Targets",
                    r.as_ref().map(|r| r.targets.join(", ")).unwrap_or_default(),
                    "host:port, comma separated",
                ),
                Field::choice(
                    "Balance",
                    &L4Balance::ALL.map(|b| b.as_str()),
                    r.as_ref().map_or("source_ip", |r| r.load_balance.as_str()),
                    "for several targets",
                ),
                Field::text(
                    "SNI names",
                    r.as_ref()
                        .map(|r| r.server_names.join(", "))
                        .unwrap_or_default(),
                    "tls/quic only: route by server name (optional)",
                ),
                Field::text(
                    "ALPN",
                    r.as_ref().map(|r| r.alpn.join(", ")).unwrap_or_default(),
                    "tls/quic only: e.g. h2, h3 (optional)",
                ),
            ],
        ),
    );
}

pub fn submit_route(app: &mut App, idx: Option<usize>, f: &mut Form) -> Result<()> {
    need(!f.get(0).is_empty(), "name is required")?;
    let targets: Vec<String> = csv(f.get(2))
        .iter()
        .map(|t| bastion_core::check::local_target(t))
        .collect();
    need(!targets.is_empty(), "add at least one target")?;
    need(
        targets.iter().all(|t| {
            t.rsplit_once(':')
                .is_some_and(|(_, p)| p.parse::<u16>().is_ok())
        }),
        "each target must look like host:port",
    )?;
    let route = Route {
        name: f.get(0).into(),
        protocol: Proto::parse(f.get(1)).unwrap_or(Proto::Tls),
        targets,
        load_balance: L4Balance::ALL
            .into_iter()
            .find(|b| b.as_str() == f.get(3))
            .unwrap_or_default(),
        server_names: csv(f.get(4)),
        alpn: csv(f.get(5)),
        group: match idx {
            Some(i) => app.cfg.l4.routes[i].group.clone(),
            None => groups::default_group(app),
        },
    };
    match idx {
        Some(i) => app.cfg.l4.routes[i] = route,
        None => {
            app.cfg.l4.routes.push(route);
            app.sel_route.select(Some(app.cfg.l4.routes.len() - 1));
        }
    }
    applied(app);
    Ok(())
}

pub fn submit_settings(app: &mut App, f: &mut Form) -> Result<()> {
    app.cfg.l4.listen_port = f
        .get(0)
        .parse()
        .map_err(|_| anyhow::anyhow!("port must be a number"))?;
    app.cfg.l4.front = f.yes(1);
    app.cfg.l4.rpxy_port = f
        .get(2)
        .parse()
        .map_err(|_| anyhow::anyhow!("the HTTP proxy port must be a number"))?;
    app.cfg.l4.send_proxy_protocol = f.yes(3);
    if app.cfg.l4.front {
        // the HTTP proxy has to move off the public port; rewrite and reload it too
        let _ = Service::Rpxy.write_config(&app.home, &app.cfg);
    }
    applied(app);
    Ok(())
}

pub fn applied(app: &mut App) {
    app.save();
    match Service::RpxyL4.write_config(&app.home, &app.cfg) {
        Ok(_) => {
            let running = matches!(Service::RpxyL4.status(&app.home), Status::Running(_));
            app.say(
                if running {
                    "saved · rpxy-l4 is reloading the new config"
                } else {
                    "saved · press s to start rpxy-l4"
                },
                true,
            )
        }
        Err(e) => app.say(format!("saved, but not applied: {e:#}"), false),
    }
}
