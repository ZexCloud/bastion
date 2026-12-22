use super::*;
use crate::form::Field;
use bastion_core::groups::Class;
use bastion_core::proxy::{App as Site, LoadBalance, Tls, Upstream};
use ratatui::widgets::{Cell, Row, Table};

pub fn draw(app: &mut App, f: &mut Frame, r: Rect) {
    let rows = Layout::vertical([
        Constraint::Length(5),
        Constraint::Min(5),
        Constraint::Length(9),
    ])
    .split(r);
    let p = &app.cfg.proxy;
    let auto = bastion_core::ports::plan(&app.home, &app.cfg).apps.len();
    let auto_note = if auto > 0 {
        format!(" · +{auto} site(s) from the Ports tab (automatic)")
    } else {
        String::new()
    };
    let extra = vec![
        Span::styled(
            if app.cfg.l4.front {
                format!(
                    "   public :{} http · :{} https internal (the public :{} is held by the L4 proxy)",
                    p.listen_port, app.cfg.l4.rpxy_port, p.listen_port_tls
                )
            } else {
                format!(
                    "   public :{} http · :{} https (the L4 proxy is not in front)",
                    p.listen_port, p.listen_port_tls
                )
            },
            dim(),
        ),
        Span::styled(auto_note, dim()),
    ];
    f.render_widget(svc_card(app, Service::Rpxy, extra), rows[0]);

    let head = Row::new(
        ["Site", "Domain", "TLS", "Upstreams", "Balance"].map(|h| Cell::from(h).style(dim())),
    );
    let vis = groups::shown(app, Class::App);
    let body: Vec<Row> = vis
        .iter()
        .map(|i| {
            let a = &p.apps[*i];
            let tls_c = match a.tls {
                Tls::Off => warn(),
                _ => good(),
            };
            Row::new(vec![
                Cell::from(a.name.clone()).style(bold(text())),
                Cell::from(a.server_name.clone()).style(Style::default().fg(accent())),
                Cell::from(a.tls.label()).style(Style::default().fg(tls_c)),
                Cell::from(
                    a.upstreams
                        .iter()
                        .map(show_up)
                        .collect::<Vec<_>>()
                        .join(", "),
                ),
                Cell::from(a.load_balance.as_str()).style(dim()),
            ])
        })
        .collect();
    let title = format!(
        "Sites ({})   n new · e edit · d delete · p ports/ACME email · s start/stop · i install",
        p.apps.len()
    );
    if groups::nothing(app, f, rows[1], Class::App, &title) {
    } else if body.is_empty() {
        f.render_widget(Paragraph::new(vec![Line::raw(""), Line::from(Span::styled("  No sites yet. Press n to publish your first one:", bold(text()))), Line::from(Span::styled("  domain → where the app really runs, with HTTPS from Let's Encrypt in one step.", dim()))]).block(panel(title, true)), rows[1]);
    } else {
        groups::table(
            f,
            Table::new(
                body,
                [
                    Constraint::Length(14),
                    Constraint::Length(26),
                    Constraint::Length(14),
                    Constraint::Min(20),
                    Constraint::Length(14),
                ],
            )
            .header(head)
            .row_highlight_style(selected())
            .block(panel(title, true)),
            rows[1],
            &mut app.sel_app,
            &vis,
        );
    }
    log_panel(app, Service::Rpxy, rows[2], f);
}

fn show_up(u: &Upstream) -> String {
    if u.tls {
        format!("https://{}", u.location)
    } else {
        u.location.clone()
    }
}

fn parse_up(s: &str) -> Upstream {
    if let Some(r) = s.strip_prefix("https://") {
        Upstream {
            location: bastion_core::check::local_target(r.trim_end_matches('/')),
            tls: true,
        }
    } else {
        Upstream {
            location: bastion_core::check::local_target(
                s.trim_start_matches("http://").trim_end_matches('/'),
            ),
            tls: false,
        }
    }
}

pub fn key(app: &mut App, k: KeyEvent) {
    let n = app.cfg.proxy.apps.len();
    if groups::nav_shown(app, Class::App, k) {
        return;
    }
    let sel = app.sel_app.selected();
    match k.code {
        KeyCode::Char('n') => open_app_form(app, None),
        KeyCode::Char('e') | KeyCode::Enter => {
            if let Some(i) = sel {
                if i < n {
                    open_app_form(app, Some(i))
                }
            }
        }
        KeyCode::Char('d') => {
            if let Some(i) = sel {
                if i < n {
                    app.modal = Modal::Confirm(
                        format!("Delete site '{}'?", app.cfg.proxy.apps[i].name),
                        Action::DeleteApp(i),
                    );
                }
            }
        }
        KeyCode::Char('s') => svc_toggle(app, Service::Rpxy),
        KeyCode::Char('i') => svc_install(app, Service::Rpxy, Source::Release),
        KeyCode::Char('I') => svc_install(app, Service::Rpxy, Source::Git),
        KeyCode::Char('p') => {
            let p = &app.cfg.proxy;
            app.modal = Modal::Form(
                FormId::ProxySettings,
                Form::new(
                    "HTTP proxy settings",
                    vec![
                        Field::text(
                            "HTTP port",
                            p.listen_port.to_string(),
                            "plain http, usually 80",
                        ),
                        Field::text("HTTPS port", p.listen_port_tls.to_string(), "usually 443"),
                        Field::text(
                            "ACME email",
                            p.acme_email.clone(),
                            "Let's Encrypt contact; required for automatic certificates",
                        ),
                        Field::toggle(
                            "Shared conn.",
                            p.shared_connections,
                            "browsers may load several of your sites over one connection; off = error 421 for some",
                        ),
                    ],
                ),
            );
        }
        _ => {}
    }
}

fn open_app_form(app: &mut App, idx: Option<usize>) {
    let a = idx.map(|i| app.cfg.proxy.apps[i].clone());
    let (cert, keyp) = match a.as_ref().map(|a| &a.tls) {
        Some(Tls::Files { cert, key }) => (cert.clone(), key.clone()),
        Some(Tls::Managed { cert }) => (cert.clone(), String::new()),
        _ => (String::new(), String::new()),
    };
    let tls = match a.as_ref().map(|a| &a.tls) {
        Some(Tls::Off) => "off",
        Some(Tls::Files { .. }) => "own cert",
        Some(Tls::Managed { .. }) => "managed cert",
        _ => "acme",
    };
    app.modal = Modal::Form(
        FormId::App(idx),
        Form::new(
            if idx.is_some() {
                "Edit site"
            } else {
                "New site"
            },
            vec![
                Field::text(
                    "Name",
                    a.as_ref().map(|a| a.name.clone()).unwrap_or_default(),
                    "short label, e.g. blog",
                ),
                Field::text(
                    "Domain",
                    a.as_ref()
                        .map(|a| a.server_name.clone())
                        .unwrap_or_default(),
                    "what visitors type, e.g. blog.example.org",
                ),
                Field::text(
                    "Upstreams",
                    a.as_ref()
                        .map(|a| {
                            a.upstreams
                                .iter()
                                .map(show_up)
                                .collect::<Vec<_>>()
                                .join(", ")
                        })
                        .unwrap_or_default(),
                    "where it runs: 127.0.0.1:3000, https://10.0.0.5:8443 (comma separated)",
                ),
                Field::choice(
                    "Balance",
                    &LoadBalance::ALL.map(|l| l.as_str()),
                    a.as_ref().map_or("none", |a| a.load_balance.as_str()),
                    "only matters with several upstreams",
                ),
                Field::choice(
                    "HTTPS",
                    &["acme", "managed cert", "own cert", "off"],
                    tls,
                    "acme = rpxy's own Let's Encrypt (needs inbound 443) · managed cert = from the Certificates tab (DNS challenge, wildcards, works behind CG-NAT)",
                ),
                Field::text(
                    "Cert file",
                    cert,
                    "own cert: file path · managed cert: certificate name",
                ),
                Field::text("Key file", keyp, "only for 'own cert'"),
                Field::toggle(
                    "Redirect",
                    a.as_ref().is_none_or(|a| a.https_redirection),
                    "send http visitors to https",
                ),
            ],
        ),
    );
}

pub fn submit_app(app: &mut App, idx: Option<usize>, f: &mut Form) -> Result<()> {
    need(!f.get(0).is_empty(), "name is required")?;
    need(!f.get(1).is_empty(), "domain is required")?;
    let ups: Vec<Upstream> = csv(f.get(2)).iter().map(|s| parse_up(s)).collect();
    need(!ups.is_empty(), "add at least one upstream")?;
    let lb = LoadBalance::ALL
        .into_iter()
        .find(|l| l.as_str() == f.get(3))
        .unwrap_or_default();
    let tls = match f.get(4) {
        "off" => Tls::Off,
        "managed cert" => {
            let n = f.get(5).trim().to_string();
            let Some(c) = app.cfg.certs.iter().find(|c| c.name == n) else {
                let have: Vec<_> = app.cfg.certs.iter().map(|c| c.name.as_str()).collect();
                bail!(
                    "put the certificate name in 'Cert file' (known: {})",
                    if have.is_empty() {
                        "none yet, add one on the Certificates tab".into()
                    } else {
                        have.join(", ")
                    }
                );
            };
            need(
                c.covers(f.get(1)),
                "that certificate does not cover this domain",
            )?;
            Tls::Managed { cert: n }
        }
        "own cert" => {
            need(
                !f.get(5).is_empty() && !f.get(6).is_empty(),
                "own cert needs both a cert and a key file",
            )?;
            Tls::Files {
                cert: f.get(5).into(),
                key: f.get(6).into(),
            }
        }
        _ => {
            need(
                !app.cfg.proxy.acme_email.is_empty(),
                "set an ACME email first (close this, press p)",
            )?;
            Tls::Acme
        }
    };
    let site = Site {
        name: f.get(0).into(),
        server_name: f.get(1).into(),
        upstreams: ups,
        load_balance: lb,
        tls,
        https_redirection: f.yes(7),
        group: match idx {
            Some(i) => app.cfg.proxy.apps[i].group.clone(),
            None => groups::default_group(app),
        },
    };
    match idx {
        Some(i) => app.cfg.proxy.apps[i] = site,
        None => {
            app.cfg.proxy.apps.push(site);
            app.sel_app.select(Some(app.cfg.proxy.apps.len() - 1));
        }
    }
    applied(app);
    Ok(())
}

pub fn submit_settings(app: &mut App, f: &mut Form) -> Result<()> {
    let http: u16 = f
        .get(0)
        .parse()
        .map_err(|_| anyhow::anyhow!("HTTP port must be a number"))?;
    let https: u16 = f
        .get(1)
        .parse()
        .map_err(|_| anyhow::anyhow!("HTTPS port must be a number"))?;
    app.cfg.proxy.listen_port = http;
    app.cfg.proxy.listen_port_tls = https;
    app.cfg.proxy.acme_email = f.get(2).into();
    app.cfg.proxy.shared_connections = f.yes(3);
    applied(app);
    Ok(())
}

/// Persist, regenerate rpxy's config; the running daemon hot-reloads it.
pub fn applied(app: &mut App) {
    app.save();
    match Service::Rpxy.write_config(&app.home, &app.cfg) {
        Ok(_) => {
            let running = matches!(Service::Rpxy.status(&app.home), Status::Running(_));
            app.say(
                if running {
                    "saved · rpxy is reloading the new config"
                } else {
                    "saved · press s to start rpxy"
                },
                true,
            )
        }
        Err(e) => app.say(format!("saved, but not applied: {e:#}"), false),
    }
}
