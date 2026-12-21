use super::*;
use crate::form::Field;
use bastion_core::groups::Class;
use bastion_core::{
    acme::{self, CAS, CertEntry},
    auto, daemon, ports as core_ports,
};
use ratatui::widgets::{Cell, Row, Table};

fn cur(app: &App) -> Option<usize> {
    app.sel_cert.selected().filter(|i| *i < app.cfg.certs.len())
}

pub fn draw(app: &mut App, f: &mut Frame, r: Rect) {
    let rows = Layout::vertical([Constraint::Length(4), Constraint::Min(6)]).split(r);
    let running = daemon::status(&app.home).is_some();
    f.render_widget(
        Paragraph::new(vec![
            Line::from(vec![
                Span::raw(" "),
                if running {
                    pill("● renewing automatically", good())
                } else {
                    pill("○ background process stopped", bad())
                },
                Span::styled(
                    "  certificates renew 30 days before they expire (start the process on the Dynamic DNS tab, s)",
                    dim(),
                ),
            ]),
            Line::from(Span::styled(
                " DNS challenge: no open port needed, so it works behind CG-NAT, and it can issue wildcards (*.example.org).",
                dim(),
            )),
        ])
        .block(panel("Certificates · ACME DNS-01", true)),
        rows[0],
    );
    if app.cfg.certs.is_empty() {
        f.render_widget(
            Paragraph::new(vec![
                Line::raw(""),
                Line::from(Span::styled("  No certificates yet. Press a to add one.", bold(text()))),
                Line::from(Span::styled(
                    "  You need a DNS account (Dynamic DNS tab, A) at the provider that hosts your domain's DNS.",
                    dim(),
                )),
                Line::from(Span::styled(
                    "  Then pick 'managed cert' as the HTTPS mode of a site in HTTP proxy.",
                    dim(),
                )),
            ])
            .block(panel("Certificates", true)),
            rows[1],
        );
        return;
    }
    let now = bastion_core::ddns::now();
    let users = core_ports::cert_users(&app.home, &app.cfg);
    let head = Row::new(
        ["Name", "Domains", "CA", "Expires", "Status"].map(|h| Cell::from(h).style(dim())),
    );
    if groups::nothing(app, f, rows[1], Class::Cert, "Certificates") {
        return;
    }
    let vis = groups::shown(app, Class::Cert);
    let body: Vec<Row> = vis
        .iter()
        .map(|i| {
            let c = &app.cfg.certs[*i];
            let m = acme::meta(&app.home, c);
            let (exp, ec) = match &m {
                Some(m) if m.not_after > 0 => {
                    let d = m.not_after.saturating_sub(now) / 86400;
                    (
                        format!("{d} days"),
                        if d < 14 {
                            bad()
                        } else if d < 30 {
                            accent()
                        } else {
                            good()
                        },
                    )
                }
                _ => ("-".into(), dim_c()),
            };
            let (st, sc) = match (&m, c.enabled) {
                (_, false) => ("off (kept, not used)".to_string(), dim_c()),
                (None, _) => ("not requested yet".into(), dim_c()),
                (Some(m), _) if m.ok => {
                    let used = match users.get(&c.name).map(|v| v.as_slice()) {
                        None => "not in use".to_string(),
                        Some([one]) => format!("used by {one}"),
                        Some(v) => format!("used by {} sites", v.len()),
                    };
                    if acme::is_test(&app.home, c) {
                        (format!("test: browsers warn · {used}"), warn())
                    } else {
                        (format!("✓ valid · {used}"), good())
                    }
                }
                (Some(m), _) => (
                    format!("✗ {}", m.message.lines().next().unwrap_or("")),
                    bad(),
                ),
            };
            Row::new(vec![
                Cell::from(c.name.clone()).style(bold(text())),
                Cell::from(c.domains.join(", ")).style(Style::default().fg(accent())),
                Cell::from(c.ca.clone()),
                Cell::from(exp).style(Style::default().fg(ec)),
                Cell::from(st).style(Style::default().fg(sc)),
            ])
        })
        .collect();
    groups::table(
        f,
        Table::new(
            body,
            [
                Constraint::Length(12),
                Constraint::Length(34),
                Constraint::Length(20),
                Constraint::Length(10),
                Constraint::Min(16),
            ],
        )
        .header(head)
        .row_highlight_style(selected())
        .block(panel(
            "Certificates   a add · e edit · Space on/off · d delete · i issue/renew now",
            true,
        )),
        rows[1],
        &mut app.sel_cert,
        &vis,
    );
}

pub fn key(app: &mut App, k: KeyEvent) {
    if k.code == KeyCode::Char('a') {
        return open(app, None);
    }
    if groups::nav_shown(app, Class::Cert, k) {
        return;
    }
    let Some(i) = cur(app) else { return };
    match k.code {
        KeyCode::Char('e') | KeyCode::Enter => open(app, Some(i)),
        KeyCode::Char(' ') if app.cfg.certs[i].enabled => {
            let lost = would_lose_https(app, i);
            if lost.is_empty() {
                return switch(app, i, false);
            }
            let looked_after = auto::wanted(&app.cfg);
            app.modal = Modal::Confirm(
                format!(
                    "Switch '{}' off? It is kept, but no other certificate is ready for {}: {}",
                    app.cfg.certs[i].name,
                    lost.join(", "),
                    if lost
                        .iter()
                        .all(|h| looked_after.contains(&h.to_lowercase()))
                    {
                        "http only until Bastion has a new one (about a minute; it asks for it by itself)."
                    } else {
                        "http only until you add one (a) or switch this one on again."
                    }
                ),
                Action::CertOff(i),
            );
        }
        KeyCode::Char(' ') => switch(app, i, true),
        KeyCode::Char('d') => {
            app.modal = Modal::Confirm(
                format!(
                    "Remove certificate '{}'? (files stay on disk)",
                    app.cfg.certs[i].name
                ),
                Action::DeleteCert(i),
            );
        }
        KeyCode::Char('i') => {
            let (h, cfg, c) = (app.home.clone(), app.cfg.clone(), app.cfg.certs[i].clone());
            app.spawn("requesting certificate (can take a minute)", move || {
                let m = acme::issue_and_record(&h, &cfg, &c, &mut |_| {});
                if m.ok {
                    // sites that waited for it, or can now drop a test certificate
                    if matches!(Service::Rpxy.status(&h), Status::Running(_)) {
                        core_ports::sync(&h, &cfg);
                    }
                    Ok(format!("{}: certificate issued", c.name))
                } else {
                    Err(anyhow::anyhow!("{}: {}", c.name, m.message))
                }
            });
        }
        _ => {}
    }
}

/// Sites on certificate `i` that nothing else could serve over HTTPS right now.
fn would_lose_https(app: &App, i: usize) -> Vec<String> {
    let mut cfg = app.cfg.clone();
    let name = cfg.certs[i].name.clone();
    let before = core_ports::cert_users(&app.home, &cfg)
        .remove(&name)
        .unwrap_or_default();
    acme::set_enabled(&mut cfg, i, false);
    before
        .into_iter()
        .filter(|host| acme::best(&app.home, &cfg, host).is_none())
        .collect()
}

pub fn switch(app: &mut App, i: usize, on: bool) {
    if i >= app.cfg.certs.len() {
        return;
    }
    acme::set_enabled(&mut app.cfg, i, on);
    let name = app.cfg.certs[i].name.clone();
    let word = if !on {
        format!("'{name}' is off, its files are kept")
    } else if acme::usable(&app.home, &app.cfg.certs[i])
        && !core_ports::cert_users(&app.home, &app.cfg).contains_key(&name)
    {
        format!(
            "'{name}' is on, but no site uses it: switch the other certificate off to use this one"
        )
    } else {
        format!("'{name}' is on")
    };
    ports::apply(app, &word);
}

fn open(app: &mut App, idx: Option<usize>) {
    if app.cfg.dns_accounts.is_empty() {
        return app.say("add a DNS account first (Dynamic DNS tab, A)", false);
    }
    let c = idx.map(|i| app.cfg.certs[i].clone());
    let names: Vec<&str> = app
        .cfg
        .dns_accounts
        .iter()
        .map(|a| a.name.as_str())
        .collect();
    let acct = c
        .as_ref()
        .map(|c| c.account.clone())
        .filter(|a| names.contains(&a.as_str()))
        .unwrap_or_else(|| names[0].to_string());
    app.modal = Modal::Form(
        FormId::Cert(idx),
        Form::new(
            if idx.is_some() {
                "Edit certificate"
            } else {
                "New certificate"
            },
            vec![
                Field::text(
                    "Name",
                    c.as_ref().map(|c| c.name.clone()).unwrap_or_default(),
                    "short label, e.g. main",
                ),
                Field::text(
                    "Domains",
                    c.as_ref().map(|c| c.domains.join(", ")).unwrap_or_default(),
                    "comma separated, wildcards ok: example.org, *.example.org",
                ),
                Field::choice(
                    "CA",
                    &CAS,
                    c.as_ref().map_or("letsencrypt", |c| c.ca.as_str()),
                    "letsencrypt · letsencrypt-staging (test, no limits) · zerossl (free account made for you) · custom",
                ),
                Field::text(
                    "Email",
                    c.as_ref().map(|c| c.email.clone()).unwrap_or_default(),
                    "the CA writes here if renewal breaks",
                ),
                Field::choice(
                    "DNS account",
                    &names,
                    &acct,
                    "must be the provider that hosts the domain's DNS",
                ),
                Field::text(
                    "Directory",
                    c.as_ref().map(|c| c.directory.clone()).unwrap_or_default(),
                    "only for custom: the CA's ACME directory URL",
                ),
                Field::text(
                    "EAB key id",
                    c.as_ref().map(|c| c.eab_kid.clone()).unwrap_or_default(),
                    "only for custom CAs that require account binding",
                ),
                Field::secret(
                    "EAB HMAC key",
                    "base64, from the CA (leave empty to keep the saved one)",
                ),
                Field::text(
                    "Wait (s)",
                    c.as_ref().map_or(30, |c| c.propagation_secs).to_string(),
                    "seconds to wait for the DNS record to spread before the CA checks",
                ),
                Field::toggle(
                    "Enabled",
                    c.as_ref().is_none_or(|c| c.enabled),
                    "off keeps it, but no site uses it and it is not renewed",
                ),
            ],
        ),
    );
}

pub fn submit(app: &mut App, idx: Option<usize>, f: &mut Form) -> Result<()> {
    let secs: u64 = f
        .get(8)
        .parse()
        .map_err(|_| anyhow::anyhow!("wait must be a number of seconds"))?;
    let c = CertEntry {
        name: f.get(0).to_string(),
        domains: csv(f.get(1)),
        ca: f.get(2).to_string(),
        email: f.get(3).to_string(),
        account: f.get(4).to_string(),
        directory: f.get(5).to_string(),
        ca_file: idx
            .map(|i| app.cfg.certs[i].ca_file.clone())
            .unwrap_or_default(),
        eab_kid: f.get(6).to_string(),
        eab_hmac_key: if f.get(7).is_empty() {
            idx.map(|i| app.cfg.certs[i].eab_hmac_key.clone())
                .unwrap_or_default()
        } else {
            f.get(7).to_string()
        },
        propagation_secs: secs,
        enabled: f.yes(9),
        auto: false,
        group: match idx {
            Some(i) => app.cfg.certs[i].group.clone(),
            None => groups::default_group(app),
        },
    };
    c.validate()?;
    let acct = app.cfg.dns_accounts.iter().find(|a| a.name == c.account);
    need(
        acct.is_some_and(|a| a.kind.can_txt()),
        "that DNS account cannot publish TXT records (use dynv6, DuckDNS, Cloudflare or a command)",
    )?;
    need(
        !app.cfg
            .certs
            .iter()
            .enumerate()
            .any(|(i, x)| x.name == c.name && Some(i) != idx),
        "a certificate with that name exists",
    )?;
    match idx {
        Some(i) => {
            let on = c.enabled;
            let switched = on != app.cfg.certs[i].enabled;
            app.cfg.certs[i] = c;
            if switched {
                switch(app, i, on);
                return Ok(());
            }
        }
        None => {
            app.cfg.certs.push(c);
            app.sel_cert.select(Some(app.cfg.certs.len() - 1));
        }
    }
    app.save();
    app.say(
        "saved · press i to request it now, or start the background process and it requests itself",
        true,
    );
    Ok(())
}
