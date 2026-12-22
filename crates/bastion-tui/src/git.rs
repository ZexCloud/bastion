//! The Git goal: supervise a girust server, set it up, back it up.

use crate::{
    app::*,
    form::{Field, Form},
    net::{log_panel, need, svc_card, svc_install, svc_toggle},
    theme::*,
};
use anyhow::{Result, bail};
use bastion_core::{
    girust,
    install::Source,
    service::{Service, Status},
};
use ratatui::{
    Frame,
    crossterm::event::{KeyCode, KeyEvent},
    layout::{Constraint, Layout, Rect},
    style::Style,
    text::{Line, Span},
    widgets::Paragraph,
};

pub fn draw(app: &mut App, f: &mut Frame, r: Rect) {
    let rows = Layout::vertical([
        Constraint::Length(5),
        Constraint::Min(8),
        Constraint::Length(7),
    ])
    .split(r);
    let g = &app.cfg.girust;
    let extra = vec![Span::styled(
        format!(
            "   web {}:{}{}",
            g.host,
            g.port,
            if g.ssh_port != 0 {
                format!(" · ssh :{}", g.ssh_port)
            } else {
                String::new()
            }
        ),
        dim(),
    )];
    f.render_widget(svc_card(app, Service::Girust, extra), rows[0]);

    let installed = Service::Girust.binary(&app.home).is_some();
    let running = matches!(Service::Girust.status(&app.home), Status::Running(_));
    let mut l: Vec<Line> = vec![Line::raw("")];
    let kv = |k: &str, v: String, c| {
        Line::from(vec![
            Span::styled(format!("  {k:<10}"), dim()),
            Span::styled(v, Style::default().fg(c)),
        ])
    };
    l.push(kv("address", g.public_url(&app.cfg), accent()));
    if running {
        let on_disk = std::fs::read_to_string(Service::Girust.config_path(&app.home)).ok();
        if on_disk.is_some_and(|d| d != g.render(&app.home, &app.cfg)) {
            l.push(kv(
                "restart",
                "settings changed since it started: press s to stop, then s to start".to_string(),
                warn(),
            ));
        }
    }
    let lan = g.lan_urls();
    if !lan.is_empty() {
        l.push(kv("from LAN", lan.join("   "), accent()));
    }
    l.push(kv(
        "sign-up",
        format!(
            "{}{}",
            // girust's admin page may have changed it since
            match &app.git_inst {
                Some(i) if i.signup_open => "open",
                Some(_) => "closed",
                None => &g.signup,
            },
            if g.noindex {
                " · hidden from search engines"
            } else {
                ""
            }
        ),
        text(),
    ));
    l.push(kv(
        "data",
        g.data_path(&app.home).display().to_string(),
        dim_c(),
    ));
    if !g.domain.is_empty() {
        let proxied = app
            .cfg
            .proxy
            .apps
            .iter()
            .any(|a| a.name == girust::APP_NAME);
        l.push(kv(
            "proxy",
            if proxied {
                format!(
                    "{} → {}:{} through the HTTP proxy",
                    g.domain, g.host, g.port
                )
            } else {
                "not set up".into()
            },
            text(),
        ));
    }
    l.push(Line::raw(""));
    let (headline, hints_txt, c): (&str, Vec<&str>, _) = if !installed {
        (
            "girust is not installed yet",
            vec![
                "Press i to download the newest release,",
                "or I to build it from source (needs cargo; npm adds the web interface).",
            ],
            warn(),
        )
    } else if !running {
        (
            "Stopped",
            vec!["Press c to review the settings, then s to start it."],
            dim_c(),
        )
    } else {
        match app.git_inst {
            Some(i) if i.setup_needed => (
                "First-run setup needed",
                vec![
                    "Press S to create the administrator here,",
                    "or open the address above in a browser: its setup page asks for the admin",
                    "token, which is the file .admin_token inside the data directory.",
                ],
                warn(),
            ),
            Some(_) => (
                "Ready",
                vec![
                    "Sign in at the address above.",
                    "u lists accounts · P makes one an administrator · b backs everything up.",
                ],
                good(),
            ),
            None => ("Starting…", vec!["Waiting for girust to answer."], dim_c()),
        }
    };
    l.push(Line::from(Span::styled(format!("  {headline}"), bold(c))));
    for t in hints_txt {
        l.push(Line::from(Span::styled(
            format!("  {t}"),
            Style::default().fg(text()),
        )));
    }
    l.push(Line::raw(""));
    l.push(hints(&[
        ("s", "start/stop"),
        ("c", "configure"),
        ("S", "first-run setup"),
        ("u", "accounts"),
        ("P", "promote admin"),
    ]));
    l.push(hints(&[
        ("b", "backup"),
        ("k", "check data"),
        ("i", "install release"),
        ("I", "build from git"),
    ]));
    f.render_widget(
        Paragraph::new(l).block(panel("Git host · girust", false)),
        rows[1],
    );
    log_panel(app, Service::Girust, rows[2], f);
}

pub fn key(app: &mut App, k: KeyEvent) {
    match k.code {
        KeyCode::Char('s') => svc_toggle(app, Service::Girust),
        KeyCode::Char('i') => svc_install(app, Service::Girust, Source::Release),
        KeyCode::Char('I') => svc_install(app, Service::Girust, Source::Git),
        KeyCode::Char('c') => {
            let g = &app.cfg.girust;
            app.modal = Modal::Form(
                FormId::GitSettings,
                Form::new(
                    "Git host settings",
                    vec![
                        Field::text(
                            "Address",
                            &g.host,
                            "0.0.0.0 = reachable from other devices (default) · 127.0.0.1 = only through the proxy on this machine · :: = IPv6 too",
                        ),
                        Field::text(
                            "Port",
                            g.port.to_string(),
                            "web interface and git over HTTP",
                        ),
                        Field::text(
                            "Domain",
                            &g.domain,
                            "e.g. git.example.org: Bastion adds it to the HTTP proxy for you; empty = no proxy site",
                        ),
                        Field::text(
                            "SSH port",
                            g.ssh_port.to_string(),
                            "git over SSH; 0 = off (22 is usually taken by sshd, try 2222)",
                        ),
                        Field::choice(
                            "Sign-up",
                            &["closed", "open"],
                            &g.signup,
                            "closed: only administrators create accounts · open: anyone can register",
                        ),
                        Field::toggle(
                            "No indexing",
                            g.noindex,
                            "ask search engines not to list this server",
                        ),
                        Field::text(
                            "Data dir",
                            &g.data_dir,
                            "empty = inside the Bastion home; holds repositories, the database and keys",
                        ),
                    ],
                ),
            );
        }
        KeyCode::Char('S') => {
            if Service::Girust.binary(&app.home).is_none() {
                return app.say("install girust first (i or I)", false);
            }
            if !matches!(Service::Girust.status(&app.home), Status::Running(_)) {
                return app.say(
                    "start girust first (s): setup talks to the running server",
                    false,
                );
            }
            if app.git_inst.is_some_and(|i| !i.setup_needed) {
                return app.say("already set up: an administrator exists", false);
            }
            app.modal = Modal::Form(
                FormId::GitSetup,
                Form::new(
                    "Create the administrator",
                    vec![
                        Field::text("Username", "", "lowercase letters, digits, - and _"),
                        Field::text("Email", "", "used for recovery"),
                        Field::secret("Password", "at least 8 characters"),
                        Field::secret("Repeat", "same password again"),
                    ],
                ),
            );
        }
        KeyCode::Char('P') => {
            app.modal = Modal::Form(
                FormId::GitPromote,
                Form::new(
                    "Make a user an administrator",
                    vec![Field::text("Username", "", "an existing account")],
                ),
            );
        }
        KeyCode::Char('u') => admin_modal(app, "Accounts", &["user", "list"]),
        KeyCode::Char('k') => admin_modal(app, "Data check", &["check"]),
        KeyCode::Char('b') => {
            let (h, g) = (app.home.clone(), app.cfg.girust.clone());
            app.spawn("backing up girust", move || {
                let f = g.backup(&h)?;
                Ok(format!(
                    "backup written to {} (contains secrets, keep it private)",
                    f.display()
                ))
            });
        }
        _ => {}
    }
}

fn admin_modal(app: &mut App, title: &str, args: &[&str]) {
    match app.cfg.girust.admin(&app.home, args) {
        Ok(t) => {
            app.modal = Modal::Text {
                title: title.into(),
                lines: t.lines().map(String::from).collect(),
                scroll: 0,
            }
        }
        Err(e) => app.say(format!("{e:#}"), false),
    }
}

pub fn submit_settings(app: &mut App, f: &mut Form) -> Result<()> {
    let mut g = app.cfg.girust.clone();
    g.host = f.get(0).to_string();
    g.host_chosen = true;
    g.port = f
        .get(1)
        .parse()
        .map_err(|_| anyhow::anyhow!("port must be a number"))?;
    g.domain = f.get(2).to_string();
    g.ssh_port = f
        .get(3)
        .parse()
        .map_err(|_| anyhow::anyhow!("SSH port must be a number"))?;
    g.signup = f.get(4).to_string();
    g.noindex = f.yes(5);
    g.data_dir = f.get(6).to_string();
    let errs = g.validate();
    need(errs.is_empty(), &errs.join("; "))?;
    let moved = g.data_dir != app.cfg.girust.data_dir
        && matches!(Service::Girust.status(&app.home), Status::Running(_));
    need(
        !moved,
        "stop girust before changing the data directory (existing data is not moved for you)",
    )?;
    app.cfg.girust = g;
    let proxy_changed = girust::sync_proxy(&mut app.cfg);
    app.save();
    let mut notes = vec![];
    if proxy_changed {
        match Service::Rpxy.write_config(&app.home, &app.cfg) {
            Ok(_) if app.cfg.proxy.acme_email.is_empty() && !app.cfg.girust.domain.is_empty() => {
                notes.push("the proxy site is plain http: set an ACME email in HTTP proxy settings for https".to_string())
            }
            Ok(_) => notes.push("HTTP proxy updated".into()),
            Err(e) => notes.push(format!("proxy not updated: {e:#}")),
        }
    }
    let running = matches!(Service::Girust.status(&app.home), Status::Running(_));
    match Service::Girust.reload(&app.home, &app.cfg) {
        Ok(()) => notes.insert(
            0,
            if running {
                "saved · girust restarted".into()
            } else {
                "saved · press s to start girust".into()
            },
        ),
        Err(e) => notes.insert(0, format!("saved, but not applied: {e:#}")),
    }
    app.say(notes.join(" · "), true);
    Ok(())
}

pub fn submit_setup(app: &mut App, f: &mut Form) -> Result<()> {
    need(!f.get(0).is_empty(), "username is required")?;
    need(f.get(1).contains('@'), "enter an email address")?;
    // passwords are not trimmed: read the raw values
    let (p1, p2) = (f.fields[2].value.clone(), f.fields[3].value.clone());
    if p1 != p2 {
        bail!("the two passwords differ");
    }
    need(
        p1.chars().count() >= 8,
        "password needs at least 8 characters",
    )?;
    app.cfg.girust.setup(&app.home, f.get(0), f.get(1), &p1)?;
    let url = app.cfg.girust.public_url(&app.cfg);
    app.say(
        format!("administrator '{}' created · sign in at {url}", f.get(0)),
        true,
    );
    app.git_inst = None;
    Ok(())
}

pub fn submit_promote(app: &mut App, f: &mut Form) -> Result<()> {
    need(!f.get(0).is_empty(), "username is required")?;
    let out = app
        .cfg
        .girust
        .admin(&app.home, &["user", "promote", f.get(0)])?;
    app.say(out.lines().next().unwrap_or("promoted").to_string(), true);
    Ok(())
}
