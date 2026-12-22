use super::*;
use crate::form::Field;
use bastion_core::groups::Class;
use bastion_core::{
    daemon,
    ddns::{self, Entry, V6Mode},
    dnsprov::{Account, KINDS, Provider},
};
use ratatui::widgets::{Cell, List, ListItem, Row, Table};

fn cur_entry(app: &App) -> Option<usize> {
    app.sel_ddns
        .selected()
        .filter(|i| *i < app.cfg.ddns.entries.len())
}

fn cur_acct(app: &App) -> Option<usize> {
    app.sel_acct
        .selected()
        .filter(|i| *i < app.cfg.dns_accounts.len())
}

pub fn draw(app: &mut App, f: &mut Frame, r: Rect) {
    let rows = Layout::vertical([
        Constraint::Length(4),
        Constraint::Min(6),
        Constraint::Length(6),
    ])
    .split(r);

    // --- background process card
    let running = daemon::status(&app.home);
    let pill_s = match running {
        Some(_) => pill("● running", good()),
        None => pill("○ stopped", bad()),
    };
    let detail = match running {
        Some(p) => format!(
            "  pid {p} · checks every {}s · keeps working when the dashboard is closed",
            app.cfg.ddns.interval_secs
        ),
        None => "  not running: addresses are NOT being kept up to date (s starts it, i runs it at boot)".to_string(),
    };
    f.render_widget(
        Paragraph::new(vec![
            Line::from(vec![
                Span::raw(" "),
                pill_s,
                Span::styled(detail, Style::default().fg(text())),
            ]),
            Line::from(Span::styled(
                format!(
                    " public IPv4 lookup (for providers that cannot detect it): {}",
                    app.cfg.ddns.ip_lookup_url
                ),
                dim(),
            )),
        ])
        .block(panel("Dynamic DNS · background process", true)),
        rows[0],
    );

    let cols = Layout::horizontal([Constraint::Length(30), Constraint::Min(30)]).split(rows[1]);
    let right = Layout::vertical([Constraint::Min(4), Constraint::Length(7)]).split(cols[1]);
    // --- accounts
    let items: Vec<ListItem> = app
        .cfg
        .dns_accounts
        .iter()
        .enumerate()
        .map(|(i, a)| {
            let on = Some(i) == app.sel_acct.selected();
            ListItem::new(Line::from(vec![
                Span::styled(format!(" {} ", a.name), bold(text())),
                Span::styled(a.kind.kind().to_string(), dim()),
            ]))
            .style(if on { selected() } else { Style::default() })
        })
        .collect();
    let empty = items.is_empty();
    f.render_widget(
        List::new(items).block(panel(
            "DNS accounts   A add · E edit · x delete · [ ] pick",
            false,
        )),
        cols[0],
    );
    if empty {
        // a hint inside the empty list
        let inner = Rect {
            x: cols[0].x + 2,
            y: cols[0].y + 2,
            width: cols[0].width.saturating_sub(3),
            height: 4,
        };
        f.render_widget(
            Paragraph::new(
                "Add an account first: dynv6, DuckDNS, Cloudflare, or your own URL / script.",
            )
            .style(dim())
            .wrap(ratatui::widgets::Wrap { trim: true }),
            inner,
        );
    }

    // --- entries
    let state = &app.ddns_state;
    let head = Row::new(
        ["Name", "Host", "Account", "Publishes", "Last result"].map(|h| Cell::from(h).style(dim())),
    );
    let vis = groups::shown(app, Class::Ddns);
    let body: Vec<Row> = vis
        .iter()
        .map(|i| {
            let e = &app.cfg.ddns.entries[*i];
            let mut what = vec![];
            if e.ipv4 {
                what.push("IPv4".to_string());
            }
            match e.ipv6 {
                V6Mode::Address => what.push("IPv6".into()),
                V6Mode::Prefix => what.push("IPv6 prefix".into()),
                // shown when it is really published
                V6Mode::Auto if state.get(&e.name).is_some_and(|s| !s.ipv6.is_empty()) => {
                    what.push("IPv6".into())
                }
                V6Mode::Auto => {}
                V6Mode::Off => {}
            }
            let (res, c) = match state.get(&e.name) {
                _ if !e.enabled => ("disabled".to_string(), dim_c()),
                Some(s) => (
                    format!(
                        "{} {} ago · {}",
                        if s.ok { "✓" } else { "✗" },
                        dur(ddns::now().saturating_sub(s.tried)),
                        s.message.lines().next().unwrap_or("")
                    ),
                    if s.ok { good() } else { bad() },
                ),
                None => ("not run yet".into(), dim_c()),
            };
            Row::new(vec![
                Cell::from(e.name.clone()).style(bold(text())),
                Cell::from(e.host.clone()).style(Style::default().fg(accent())),
                Cell::from(e.account.clone()),
                Cell::from(what.join(" + ")),
                Cell::from(res).style(Style::default().fg(c)),
            ])
        })
        .collect();
    if groups::nothing(app, f, right[0], Class::Ddns, "Hostnames") {
    } else if body.is_empty() {
        f.render_widget(
            Paragraph::new(vec![
                Line::raw(""),
                Line::from(Span::styled("  Nothing is kept up to date yet. Press a to add a hostname.", bold(text()))),
                Line::from(Span::styled(
                    "  Behind CG-NAT with IPv6? Publish the IPv6 address or just the prefix (dynv6 adds the host part for you).",
                    dim(),
                )),
            ])
            .block(panel("Hostnames", true)),
            right[0],
        );
    } else {
        groups::table(
            f,
            Table::new(
                body,
                [
                    Constraint::Length(12),
                    Constraint::Length(26),
                    Constraint::Length(12),
                    Constraint::Length(14),
                    Constraint::Min(16),
                ],
            )
            .header(head)
            .row_highlight_style(selected())
            .block(panel(
                "Hostnames   a add · e edit · d delete · u update now",
                true,
            )),
            right[0],
            &mut app.sel_ddns,
            &vis,
        );
    }

    // --- details of the selected hostname: what was sent and what the provider answered
    let detail: Vec<Line> = match cur_entry(app).map(|i| &app.cfg.ddns.entries[i]) {
        None => vec![Line::from(Span::styled(
            " select a hostname to see what was sent and the provider's answer",
            dim(),
        ))],
        Some(e) => {
            let kind = app
                .cfg
                .dns_accounts
                .iter()
                .find(|a| a.name == e.account)
                .map_or("missing account!", |a| a.kind.kind());
            let mut l = vec![Line::from(vec![
                Span::styled(format!(" {} ", e.host), bold(accent())),
                Span::styled(format!("via {} ({kind})", e.account), dim()),
            ])];
            if ddns::provider_of(&app.cfg, e).is_some_and(|p| e.wants_wildcard(p)) {
                let there = state.get(&e.name).is_some_and(|s| s.names_at > 0);
                l[0].push_span(Span::styled(
                    format!(
                        " · *.{} {}",
                        e.host,
                        if there { "✓" } else { "not added yet" }
                    ),
                    Style::default().fg(if there { good() } else { warn() }),
                ));
            }
            match state.get(&e.name) {
                None => l.push(Line::from(Span::styled(
                    " never tried: press u to update now",
                    dim(),
                ))),
                Some(s) => {
                    l.push(Line::from(vec![
                        Span::styled(" sent    ", dim()),
                        Span::styled(
                            if s.sent.is_empty() {
                                "nothing".to_string()
                            } else {
                                s.sent.clone()
                            },
                            Style::default().fg(text()),
                        ),
                    ]));
                    if e.ipv6 == V6Mode::Auto && !s.v6_note.is_empty() {
                        l.push(Line::from(vec![
                            Span::styled(" IPv6    ", dim()),
                            Span::styled(s.v6_note.clone(), Style::default().fg(text())),
                        ]));
                    }
                    l.push(Line::from(vec![
                        Span::styled(" answer  ", dim()),
                        Span::styled(
                            format!(
                                "{} ({} ago)",
                                s.message.replace('\n', " "),
                                dur(ddns::now().saturating_sub(s.tried))
                            ),
                            Style::default().fg(if s.ok { good() } else { bad() }),
                        ),
                    ]));
                }
            }
            l
        }
    };
    f.render_widget(
        Paragraph::new(detail)
            .wrap(ratatui::widgets::Wrap { trim: true })
            .block(panel("details", false)),
        right[1],
    );

    // --- log
    let n = rows[2].height.saturating_sub(2) as usize;
    let lines = daemon::tail_log(&app.home, n);
    let body: Vec<Line> = if lines.is_empty() {
        vec![Line::from(Span::styled(" no log output yet", dim()))]
    } else {
        lines
            .into_iter()
            .map(|l| {
                let c = if l.contains("FAILED") { bad() } else { dim_c() };
                Line::from(Span::styled(format!(" {l}"), Style::default().fg(c)))
            })
            .collect()
    };
    f.render_widget(
        Paragraph::new(body).block(panel("background log", false)),
        rows[2],
    );
}

pub fn key(app: &mut App, k: KeyEvent) {
    let na = app.cfg.dns_accounts.len();
    match k.code {
        KeyCode::Char(']') => {
            if na > 0 {
                app.sel_acct
                    .select(Some((cur_acct(app).unwrap_or(0) + 1) % na));
            }
            return;
        }
        KeyCode::Char('[') => {
            if na > 0 {
                app.sel_acct
                    .select(Some((cur_acct(app).unwrap_or(0) + na - 1) % na));
            }
            return;
        }
        KeyCode::Char('s') => {
            match daemon::status(&app.home) {
                Some(_) => match daemon::stop(&app.home) {
                    Ok(()) => app.say("background process stopped", true),
                    Err(e) => app.say(format!("{e:#}"), false),
                },
                None => match daemon::start(&app.home) {
                    Ok(p) => app.say(format!("background process started (pid {p})"), true),
                    Err(e) => app.say(format!("{e:#}"), false),
                },
            }
            return;
        }
        KeyCode::Char('i') => {
            return crate::updates::install_service(app);
        }
        KeyCode::Char('A') => return open_account(app, None),
        KeyCode::Char('E') => {
            if let Some(i) = cur_acct(app) {
                open_account(app, Some(i));
            }
            return;
        }
        KeyCode::Char('x') => {
            if let Some(i) = cur_acct(app) {
                app.modal = Modal::Confirm(
                    format!("Delete DNS account '{}'?", app.cfg.dns_accounts[i].name),
                    Action::DeleteAccount(i),
                );
            }
            return;
        }
        KeyCode::Char('a') => return open_entry(app, None),
        KeyCode::Char('p') => {
            app.modal = Modal::Form(
                FormId::DdnsSettings,
                Form::new(
                    "Dynamic DNS settings",
                    vec![
                        Field::text(
                            "Interval",
                            app.cfg.ddns.interval_secs.to_string(),
                            "seconds between checks (changes are only sent when something differs)",
                        ),
                        Field::text(
                            "IPv4 lookup",
                            &app.cfg.ddns.ip_lookup_url,
                            "plain-text 'what is my IP' URL, only used for providers that cannot detect it",
                        ),
                    ],
                ),
            );
            return;
        }
        _ => {}
    }
    if groups::nav_shown(app, Class::Ddns, k) {
        return;
    }
    let Some(i) = cur_entry(app) else { return };
    match k.code {
        KeyCode::Char('e') | KeyCode::Enter => open_entry(app, Some(i)),
        KeyCode::Char('d') => {
            app.modal = Modal::Confirm(
                format!("Stop updating '{}'?", app.cfg.ddns.entries[i].name),
                Action::DeleteDdns(i),
            );
        }
        KeyCode::Char('u') => {
            let (h, cfg, e) = (
                app.home.clone(),
                app.cfg.clone(),
                app.cfg.ddns.entries[i].clone(),
            );
            app.spawn("updating DNS", move || {
                let mut st = ddns::load_state(&h);
                let s = ddns::run_entry(&h, &cfg, &e, true, &mut st);
                if s.ok {
                    Ok(format!("{}: {}", e.name, s.message))
                } else {
                    Err(anyhow::anyhow!("{}: {}", e.name, s.message))
                }
            });
        }
        _ => {}
    }
}

fn open_account(app: &mut App, idx: Option<usize>) {
    let a = idx.map(|i| app.cfg.dns_accounts[i].clone());
    app.modal = Modal::Form(
        FormId::DdnsAccount(idx),
        Form::new(
            if idx.is_some() {
                "Edit DNS account"
            } else {
                "New DNS account"
            },
            vec![
                Field::text(
                    "Name",
                    a.as_ref().map(|a| a.name.clone()).unwrap_or_default(),
                    "your label, e.g. home-dynv6",
                ),
                Field::choice(
                    "Provider",
                    &KINDS,
                    a.as_ref().map_or("dynv6", |a| a.kind.kind()),
                    "dynv6 · duckdns · cloudflare · url (your own GET) · command (your own script)",
                ),
                Field::text(
                    "Secret",
                    a.as_ref()
                        .map(|a| a.kind.secret().to_string())
                        .unwrap_or_default(),
                    "API token, or for url: https://x/update?h={host}&ip={ipv4}&v6={ipv6}, or for command: a shell command",
                ),
            ],
        ),
    );
}

fn open_entry(app: &mut App, idx: Option<usize>) {
    if app.cfg.dns_accounts.is_empty() {
        return app.say("add a DNS account first (A)", false);
    }
    let e = idx.map(|i| app.cfg.ddns.entries[i].clone());
    let names: Vec<&str> = app
        .cfg
        .dns_accounts
        .iter()
        .map(|a| a.name.as_str())
        .collect();
    let acct = e
        .as_ref()
        .map(|e| e.account.clone())
        .filter(|a| names.contains(&a.as_str()))
        .unwrap_or_else(|| names[0].to_string());
    app.modal = Modal::Form(
        FormId::DdnsEntry(idx),
        Form::new(
            if idx.is_some() {
                "Edit hostname"
            } else {
                "Keep a hostname up to date"
            },
            vec![
                Field::text(
                    "Name",
                    e.as_ref().map(|e| e.name.clone()).unwrap_or_default(),
                    "short label",
                ),
                Field::text(
                    "Host",
                    e.as_ref().map(|e| e.host.clone()).unwrap_or_default(),
                    "the name or zone at the provider, e.g. myhome.dynv6.net",
                ),
                Field::choice("Account", &names, &acct, "which DNS account to use"),
                Field::toggle(
                    "IPv4",
                    e.as_ref().is_none_or(|e| e.ipv4),
                    "publish this connection's public IPv4 address",
                ),
                Field::choice(
                    "IPv6",
                    &V6Mode::ALL,
                    e.as_ref().map_or("auto", |e| e.ipv6.as_str()),
                    "auto = only when visitors can use it · address = always · prefix = only the /64",
                ),
                Field::text(
                    "Interface",
                    e.as_ref().map(|e| e.iface.clone()).unwrap_or_default(),
                    "where to read the IPv6 address; empty = first public one",
                ),
                Field::toggle(
                    "Enabled",
                    e.as_ref().is_none_or(|e| e.enabled),
                    "off pauses updates without deleting",
                ),
                Field::toggle(
                    "Wildcard",
                    match &e {
                        Some(e) => {
                            ddns::provider_of(&app.cfg, e).is_some_and(|p| e.wants_wildcard(p))
                        }
                        None => matches!(app.cfg.dns_accounts[0].kind, Provider::Dynv6 { .. }),
                    },
                    "every name under it leads here too (dynv6, Cloudflare)",
                ),
            ],
        ),
    );
}

pub fn submit_account(app: &mut App, idx: Option<usize>, f: &mut Form) -> Result<()> {
    need(!f.get(0).is_empty(), "name is required")?;
    need(
        !f.get(2).is_empty(),
        "the secret / URL / command is required",
    )?;
    let Some(kind) = Provider::from_kind(f.get(1), f.get(2)) else {
        bail!("unknown provider");
    };
    if let Provider::Url { url } = &kind {
        need(
            url.starts_with("http://") || url.starts_with("https://"),
            "the URL must start with https://",
        )?;
    }
    need(
        !app.cfg
            .dns_accounts
            .iter()
            .enumerate()
            .any(|(i, a)| a.name == f.get(0) && Some(i) != idx),
        "an account with that name exists",
    )?;
    let acct = Account {
        name: f.get(0).to_string(),
        kind,
    };
    match idx {
        Some(i) => {
            let old = app.cfg.dns_accounts[i].name.clone();
            // keep entries pointing at a renamed account
            for e in app.cfg.ddns.entries.iter_mut().filter(|e| e.account == old) {
                e.account = acct.name.clone();
            }
            app.cfg.dns_accounts[i] = acct;
        }
        None => {
            app.cfg.dns_accounts.push(acct);
            app.sel_acct.select(Some(app.cfg.dns_accounts.len() - 1));
        }
    }
    app.save();
    app.say(
        "account saved (tokens live in bastion.toml, which only you can read)",
        true,
    );
    Ok(())
}

pub fn submit_entry(app: &mut App, idx: Option<usize>, f: &mut Form) -> Result<()> {
    // "*.example.org" typed as the host means example.org with a wildcard
    let typed = f.get(1).to_string();
    let host = typed.trim_start_matches("*.").to_string();
    let e = Entry {
        name: f.get(0).to_string(),
        host: host.clone(),
        account: f.get(2).to_string(),
        ipv4: f.yes(3),
        ipv6: V6Mode::parse(f.get(4)),
        iface: f.get(5).to_string(),
        enabled: f.yes(6),
        wildcard: Some(f.yes(7) || typed != host),
        auto: false,
        group: match idx {
            Some(i) => app.cfg.ddns.entries[i].group.clone(),
            None => groups::default_group(app),
        },
    };
    e.validate()?;
    if let Some(a) = app.cfg.dns_accounts.iter().find(|a| a.name == e.account) {
        if e.ipv6 == V6Mode::Prefix && !a.kind.can_set_prefix() {
            bail!("{} cannot take a prefix; use 'address'", a.kind.kind());
        }
    }
    need(
        !app.cfg
            .ddns
            .entries
            .iter()
            .enumerate()
            .any(|(i, x)| x.name == e.name && Some(i) != idx),
        "a hostname entry with that name exists",
    )?;
    let mut at = match idx {
        Some(i) => {
            app.cfg.ddns.entries[i] = e;
            i
        }
        None => {
            app.cfg.ddns.entries.push(e);
            app.cfg.ddns.entries.len() - 1
        }
    };
    if typed != host {
        // the plain name may have an entry already: that one gets the wildcard
        at = ddns::plain_with_wildcard(&mut app.cfg, at);
    }
    app.sel_ddns.select(Some(at));
    app.save();
    // update right away so you see at once whether the provider accepts it
    if let Some(e) = app.cfg.ddns.entries.get(at).filter(|e| e.enabled).cloned() {
        let (h, cfg, running) = (
            app.home.clone(),
            app.cfg.clone(),
            daemon::status(&app.home).is_some(),
        );
        app.spawn("updating DNS", move || {
            let mut st = ddns::load_state(&h);
            let s = ddns::run_entry(&h, &cfg, &e, true, &mut st);
            let tail = if running {
                ""
            } else {
                " (the background process is NOT running: press s, or it will not be kept up to date)"
            };
            if s.ok {
                Ok(format!("{}: {}{tail}", e.name, s.message))
            } else {
                Err(anyhow::anyhow!("{}: {}{tail}", e.name, s.message))
            }
        });
    }
    Ok(())
}

pub fn submit_settings(app: &mut App, f: &mut Form) -> Result<()> {
    let n: u64 = f
        .get(0)
        .parse()
        .map_err(|_| anyhow::anyhow!("interval must be a number of seconds"))?;
    need(
        (30..=86400).contains(&n),
        "interval must be between 30 and 86400 seconds",
    )?;
    need(
        f.get(1).starts_with("http"),
        "the lookup URL must start with http",
    )?;
    app.cfg.ddns.interval_secs = n;
    app.cfg.ddns.ip_lookup_url = f.get(1).to_string();
    app.save();
    Ok(())
}
