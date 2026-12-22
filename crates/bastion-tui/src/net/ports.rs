use super::*;
use crate::form::Field;
use bastion_core::groups::Class;
use bastion_core::{
    auto,
    dnsprov::{Account, Provider},
    ports::{self, Expose, Kind, Verdict},
    selfupdate::{self, Access, Priv},
};
use ratatui::widgets::{Cell, Row, Table};

fn cur(app: &App) -> Option<usize> {
    app.sel_port.selected().filter(|i| *i < app.cfg.ports.len())
}

pub fn draw(app: &mut App, f: &mut Frame, r: Rect) {
    let rows = Layout::vertical([
        Constraint::Length(5),
        Constraint::Min(5),
        Constraint::Length(7),
    ])
    .split(r);
    let plan = ports::plan(&app.home, &app.cfg);
    let open = plan.instances.len();
    let dns = if app.cfg.dns_accounts.is_empty() {
        Line::from(Span::styled(
            " No DNS connected: press D once, and websites get their name and HTTPS by themselves.",
            Style::default().fg(warn()),
        ))
    } else {
        Line::from(Span::styled(
            format!(
                " DNS connected: {}   (D connects another)",
                app.cfg
                    .dns_accounts
                    .iter()
                    .map(|a| a.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            dim(),
        ))
    };
    let dns = match ports::blocked_port(&app.home, &app.cfg) {
        Some(p) => Line::from(Span::styled(
            format!(" Not allowed to use port {p}: press F to fix (asks for sudo once)."),
            Style::default().fg(bad()),
        )),
        None => dns,
    };
    f.render_widget(
        Paragraph::new(vec![
            Line::from(Span::styled(
                format!(
                    " {} entries · {} websites · {} own port{}",
                    app.cfg.ports.len(),
                    plan.apps.len(),
                    open,
                    if open == 1 { "" } else { "s" },
                ),
                bold(text()),
            )),
            dns,
            router::summary(app, &bastion_core::router::load_state(&app.home)),
        ])
        .block(panel("Ports · automatic", true)),
        rows[0],
    );
    let l4_up = matches!(Service::RpxyL4.status(&app.home), Status::Running(_));
    let rpxy_up = matches!(Service::Rpxy.status(&app.home), Status::Running(_));
    if app.cfg.ports.is_empty() {
        f.render_widget(
            Paragraph::new(vec![
                Line::raw(""),
                Line::from(Span::styled("  Press n to host a page of your own: a welcome page, a letter, some files for a friend.", bold(text()))),
                Line::raw(""),
                Line::from(Span::styled("  Press a for a program that already runs, or any other port:", bold(text()))),
                Line::raw(""),
                Line::from(Span::styled("  An app:      web   blog.example.org   goes to 2368     (name and HTTPS are set up for you)", dim())),
                Line::from(Span::styled("  SSH:         tcp   2222               goes to 10.0.0.2:22", dim())),
                Line::from(Span::styled("  WireGuard:   udp   51820              goes to 51820", dim())),
            ])
            .block(panel("n host a site · a open a port or app", true)),
            rows[1],
        );
    } else if groups::nothing(app, f, rows[1], Class::Port, "Ports") {
    } else {
        let head = Row::new(
            ["Name", "Address", "Type", "Goes to", "Group", "State"]
                .map(|h| Cell::from(h).style(dim())),
        );
        let vis = groups::shown(app, Class::Port);
        let body: Vec<Row> = vis
            .iter()
            .map(|i| (&app.cfg.ports[*i], &plan.verdicts[*i]))
            .map(|(e, v)| {
                let public = match (e.kind, v) {
                    (Kind::Web | Kind::Site, _) => e.hostname.clone(),
                    (_, Verdict::Shared) => format!("{} {}", e.public_port, e.hostname),
                    _ => e.public_port.to_string(),
                };
                let (state, c) = match v {
                    Verdict::Disabled if e.enabled => ("time is over".to_string(), dim_c()),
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
                // running is not the same as working
                let who = match v {
                    Verdict::Web { .. } => e.hostname.trim().to_lowercase(),
                    _ => e.name.clone(),
                };
                let silent = format!("{who}: nothing answers");
                let (state, c) = if app
                    .health
                    .issues
                    .iter()
                    .any(|i| i.text.starts_with(&silent))
                {
                    (
                        if e.kind == Kind::Site {
                            "✗ not being served: press !".to_string()
                        } else {
                            format!("✗ nothing answers on {}", e.target)
                        },
                        bad(),
                    )
                } else {
                    (state, c)
                };
                let (state, c) = match v {
                    Verdict::Web { .. } if e.auto && !state.starts_with('✗') => {
                        let (fine, line) = auto::status(&app.home, &app.cfg, e);
                        let c = if fine {
                            good()
                        } else if line.contains('✗') || line.contains("no DNS") {
                            bad()
                        } else {
                            warn()
                        };
                        (line, c)
                    }
                    _ => (state, c),
                };
                let left = super::sites::left(e);
                let state = if left.is_empty() || !e.active() {
                    state
                } else {
                    format!("{left} · {state}")
                };
                Row::new(vec![
                    Cell::from(e.name.clone()).style(bold(text())),
                    Cell::from(public).style(Style::default().fg(accent())),
                    Cell::from(e.kind.as_str()).style(Style::default().fg(accent2())),
                    Cell::from(match (e.kind, e.site.password.is_empty()) {
                        (Kind::Site, true) => "files here".to_string(),
                        (Kind::Site, false) => "files · password".into(),
                        _ => e.target.clone(),
                    }),
                    Cell::from(e.group.clone()).style(dim()),
                    Cell::from(state).style(Style::default().fg(c)),
                ])
            })
            .collect();
        groups::table(
 f,
            Table::new(
                body,
                [
                    Constraint::Length(10),
                    Constraint::Length(26),
                    Constraint::Length(7),
                    Constraint::Length(17),
                    Constraint::Length(11),
                    Constraint::Min(30),
                ],
            )
            .header(head)
            .row_highlight_style(selected())
            .block(panel(
                "n host a site · a open a port or app · e edit · w write page · d delete · space on/off · r apply",
                true,
            )),
            rows[1],
            &mut app.sel_port,
&vis,
        );
    }
    // what the selected entry turned into
    let mut lines = vec![];
    if let Some(i) = cur(app) {
        let e = &app.cfg.ports[i];
        if e.kind == Kind::Site {
            lines.push(Line::from(Span::styled(
                format!(
                    " files: {}   (w writes the page; or copy files there)",
                    e.target
                ),
                bold(text()),
            )));
            let kept = bastion_core::sites::withheld_copies(std::path::Path::new(&e.target));
            if !kept.is_empty() {
                lines.push(Line::from(Span::styled(
                    format!(" backup copies, not shown to visitors: {}", kept.join(", ")),
                    dim(),
                )));
            }
        }
        match &plan.verdicts[i] {
            Verdict::Web { .. } if e.auto => {
                let (_, line) = auto::status(&app.home, &app.cfg, e);
                lines.push(Line::from(Span::styled(
                    if e.kind == Kind::Site {
                        format!(" https://{}", e.hostname)
                    } else {
                        format!(" https://{} → {}", e.hostname, e.target)
                    },
                    bold(text()),
                )));
                lines.push(Line::from(Span::styled(format!(" {line}"), dim())));
                lines.push(Line::from(Span::styled(
                    if app.cfg.router.on() {
                        " Details: DDNS, Certs and Zones tabs. Router: u."
                    } else {
                        " Details: DDNS, Certs and Zones tabs. Your router must forward ports 80 and 443 here (u does it)."
                    },
                    dim(),
                )));
            }
            Verdict::Web { https } => {
                lines.push(Line::from(Span::styled(
                    if e.kind == Kind::Site {
                        format!(" served by Bastion as {}", e.hostname)
                    } else {
                        format!(
                            " HTTP proxy site '{}' for {} → {}",
                            e.name, e.hostname, e.target
                        )
                    },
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
            Verdict::Disabled if e.enabled => lines.push(Line::from(Span::styled(
                " its time is over, so it is closed; the files are still there. e gives it more time.",
                dim(),
            ))),
            Verdict::Disabled => lines.push(Line::from(Span::styled(
                " switched off: nothing is generated for it (space turns it on).",
                dim(),
            ))),
        }
    }
    f.render_widget(
        Paragraph::new(lines)
            .wrap(ratatui::widgets::Wrap { trim: false })
            .block(panel("Selected", false)),
        rows[2],
    );
}

pub fn key(app: &mut App, k: KeyEvent) {
    if let KeyCode::Char(c @ ('a' | 'n')) = k.code {
        let site = c == 'n';
        if app.cfg.dns_accounts.is_empty() {
            return open_connect(app, Some(site));
        }
        return if site {
            super::sites::open(app, None)
        } else {
            open_form(app, None)
        };
    }
    if k.code == KeyCode::Char('F') {
        return fix_ports(app);
    }
    if k.code == KeyCode::Char('u') {
        return router::open(app);
    }
    if k.code == KeyCode::Char('D') {
        return open_connect(app, None);
    }
    if k.code == KeyCode::Char('r') {
        return apply(app, "applied");
    }
    if groups::nav_shown(app, Class::Port, k) {
        return;
    }
    let Some(i) = cur(app) else { return };
    match k.code {
        KeyCode::Char('e') | KeyCode::Enter if app.cfg.ports[i].kind == Kind::Site => {
            super::sites::open(app, Some(i))
        }
        KeyCode::Char('e') | KeyCode::Enter => open_form(app, Some(i)),
        KeyCode::Char('w') if app.cfg.ports[i].kind == Kind::Site => {
            super::sites::edit_page(app, i)
        }
        KeyCode::Char('w') => app.say("only sites hosted here (n) have a page to write", false),
        KeyCode::Char(' ') => {
            app.cfg.ports[i].enabled = !app.cfg.ports[i].enabled;
            apply(app, "saved");
        }
        KeyCode::Char('d') => {
            app.modal = Modal::Confirm(
                format!(
                    "Close '{}'? ({})",
                    app.cfg.ports[i].name,
                    if app.cfg.ports[i].kind == Kind::Site {
                        "its files stay on disk"
                    } else {
                        "its proxy setup is removed"
                    }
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
    let address = e.map_or(String::new(), |e| match e.kind {
        Kind::Web | Kind::Site => e.hostname.clone(),
        _ => format!("{} {}", e.public_port, e.hostname)
            .trim()
            .to_string(),
    });
    let group = groups::field(
        app,
        &e.map_or_else(|| groups::default_group(app), |e| e.group.clone()),
    );
    app.modal = Modal::Form(
        FormId::Port(idx),
        Form::new(
            if idx.is_some() {
                "Edit entry"
            } else {
                "Open a port"
            },
            vec![
                Field::choice(
                    "Type",
                    &[Kind::Web, Kind::Tcp, Kind::Udp, Kind::Both].map(|k| k.as_str()),
                    e.map_or("web", |e| e.kind.as_str()),
                    "web = an app already running here · tcp/udp = anything else (SSH, games...)",
                ),
                Field::text(
                    "Address",
                    address,
                    "web: blog.example.org · tcp/udp: the public port, e.g. 2222",
                ),
                Field::text(
                    "Goes to",
                    e.map(|e| e.target.clone()).unwrap_or_default(),
                    "the real service: 2368 (on this machine) or 10.0.0.2:22",
                ),
                Field::toggle(
                    "Automatic",
                    e.is_none_or(|e| e.auto),
                    "web: also point the name here and get an HTTPS certificate",
                ),
                Field::text(
                    "Name",
                    e.map(|e| e.name.clone()).unwrap_or_default(),
                    "optional label, made up for you if empty",
                ),
                group,
            ],
        ),
    );
}

/// "2368" means this machine.
fn full_target(t: &str) -> String {
    let t = t.trim();
    if t.parse::<u16>().is_ok() {
        format!("127.0.0.1:{t}")
    } else {
        bastion_core::check::local_target(t)
    }
}

pub fn submit(app: &mut App, idx: Option<usize>, f: &mut Form) -> Result<()> {
    let kind = Kind::parse(f.get(0));
    let address = f.get(1).trim().to_string();
    let (port, hostname) = if kind == Kind::Web {
        (0, site_name(&address)?)
    } else {
        let (p, host) = address.split_once(' ').unwrap_or((&address, ""));
        let p = p
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| anyhow::anyhow!("the address is the public port, e.g. 2222"))?;
        (p, host.trim().to_lowercase())
    };
    let target = full_target(f.get(2));
    need(
        target
            .rsplit_once(':')
            .is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok()),
        "'Goes to' is a port on this machine (2368) or host:port",
    )?;
    let mut name = f.get(4).trim().to_string();
    if name.is_empty() {
        let base = match kind {
            Kind::Web | Kind::Site => hostname.split('.').next().unwrap_or("web").to_string(),
            _ => format!("{}-{port}", kind.as_str().replace('+', "-")),
        };
        name = free_name(app, &base, idx);
    }
    let old = idx.map(|i| app.cfg.ports[i].clone());
    let e = Expose {
        name,
        kind,
        public_port: port,
        target,
        hostname,
        enabled: old.as_ref().is_none_or(|e| e.enabled),
        auto: f.yes(3),
        until: old.as_ref().map_or(0, |e| e.until),
        site: Default::default(),
        group: bastion_core::groups::tidy(&app.cfg, f.get(5)),
    };
    store(app, idx, e);
    Ok(())
}

/// A site's name from what was typed or pasted.
pub fn site_name(typed: &str) -> Result<String> {
    let host = typed
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/')
        .to_lowercase();
    need(
        host.contains('.')
            && !host.starts_with('.')
            && !host.contains("..")
            && host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.'),
        "the address of a website is its name, e.g. blog.example.org",
    )?;
    Ok(host)
}

/// `base`, or `base-2`, `base-3`... when it is taken.
pub fn free_name(app: &App, base: &str, idx: Option<usize>) -> String {
    let taken = |n: &str| {
        app.cfg
            .ports
            .iter()
            .enumerate()
            .any(|(i, e)| Some(i) != idx && e.name == n)
    };
    let mut name = base.to_string();
    let mut n = 2;
    while taken(&name) {
        name = format!("{base}-{n}");
        n += 1;
    }
    name
}

/// Put a new or edited row in place and make it real.
pub fn store(app: &mut App, idx: Option<usize>, e: Expose) {
    // show the row even when it was put outside the group being looked at
    let g = e.group.clone();
    match idx {
        Some(i) => app.cfg.ports[i] = e,
        None => {
            app.cfg.ports.push(e);
            app.sel_port.select(Some(app.cfg.ports.len() - 1));
        }
    }
    if groups::default_group(app) != g {
        app.filter = Default::default();
    }
    apply(app, "saved");
}

/// Allow ports 80/443: asks for the sudo password when sudo wants one.
fn fix_ports(app: &mut App) {
    match selfupdate::sudo_state() {
        Access::Passwordless | Access::Direct => {
            apply_with(app, "ports allowed", Some(Priv::NoPrompt))
        }
        Access::NeedsPassword => {
            app.modal = Modal::Form(
                FormId::SudoPorts,
                Form::new(
                    "sudo password",
                    vec![Field::secret(
                        "Password",
                        "to let the proxies use ports 80/443 (setcap). Used once, never saved",
                    )],
                ),
            );
        }
        Access::NoSudo => app.say("sudo is not installed: run Bastion as root instead", false),
    }
}

pub fn submit_sudo(app: &mut App, f: &mut Form) -> Result<()> {
    use zeroize::Zeroize;
    let pw = zeroize::Zeroizing::new(f.get(0).to_string());
    f.fields[0].value.zeroize();
    need(!pw.is_empty(), "type your password")?;
    need(app.busy.is_none(), "busy, try again in a moment")?;
    selfupdate::check_password(&pw)?;
    apply_with(app, "ports allowed", Some(Priv::Password(pw)));
    Ok(())
}

const CONNECT: [&str; 3] = ["dynv6", "cloudflare", "duckdns"];

/// The one-time step that makes names and certificates automatic.
pub fn open_connect(app: &mut App, then: Option<bool>) {
    let then_add = then.is_some();
    app.modal = Modal::Form(
        FormId::ConnectDns(then),
        Form::new(
            if then_add {
                "First, connect your DNS (once)"
            } else {
                "Connect your DNS"
            },
            vec![
                Field::choice(
                    "Provider",
                    &CONNECT,
                    "dynv6",
                    "where your domain's DNS lives",
                ),
                Field::secret(
                    "Token",
                    if then_add {
                        "dynv6: dynv6.com/keys, HTTP token · empty + Enter = skip"
                    } else {
                        "dynv6: dynv6.com/keys, HTTP token"
                    },
                ),
            ],
        ),
    );
}

pub fn submit_connect(app: &mut App, then: Option<bool>, f: &mut Form) -> Result<()> {
    let then_add = then.is_some();
    let token = f.get(1).trim().to_string();
    if token.is_empty() {
        need(then_add, "paste the token")?;
    } else {
        let provider = f.get(0).to_string();
        let kind = Provider::from_kind(&provider, &token)
            .ok_or_else(|| anyhow::anyhow!("unknown provider"))?;
        let mut name = provider.clone();
        let mut n = 2;
        while app.cfg.dns_accounts.iter().any(|a| a.name == name) {
            name = format!("{provider}-{n}");
            n += 1;
        }
        app.cfg.dns_accounts.push(Account { name, kind });
    }
    if let Some(site) = then {
        app.save();
        if site {
            super::sites::open(app, None);
        } else {
            open_form(app, None);
        }
    } else {
        apply(app, "DNS connected");
    }
    Ok(())
}

/// Save, then let Bastion set up names and certificates and start/reload/stop the proxies.
pub fn apply(app: &mut App, word: &str) {
    apply_with(app, word, None);
}

/// `grant`: first let the proxies use the low ports, with this way of becoming root.
fn apply_with(app: &mut App, word: &str, grant: Option<Priv>) {
    app.save();
    if app.busy.is_some() {
        app.say("saved · still busy, press r in a moment to apply", false);
        return;
    }
    let (h, cfg) = (app.home.clone(), app.cfg.clone());
    let word = word.to_string();
    app.spawn_job("setting things up", move || {
        if let Some(how) = grant
            && let Err(e) = ports::grant_low_ports(&h, how)
        {
            return Job::Failed(format!("{e:#}"));
        }
        // with what others changed in the file meanwhile
        let cfg = bastion_core::Config::load(&h).unwrap_or(cfg);
        let changes = auto::provision(&h, &cfg);
        let mut cfg = cfg;
        changes.apply(&mut cfg);
        let (ok, mut lines) = ports::sync(&h, &cfg);
        // reads the saved settings; names and certificates made just now do not change the ports
        lines.extend(bastion_core::router::after_change(&h, &cfg));
        let text = if lines.is_empty() {
            word
        } else {
            format!("{word} · {}", lines.join(" · "))
        };
        Job::Provisioned { changes, ok, text }
    });
}
