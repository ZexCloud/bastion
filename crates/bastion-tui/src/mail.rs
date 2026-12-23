//! The Mail & Cloud goal: a Stalwart server for calendars, contacts and files.

use crate::{
    app::*,
    form::{Field, Form},
    net::{log_panel, nav, need, svc_card, svc_install, svc_toggle},
    theme::*,
};
use anyhow::Result;
use bastion_core::{
    install::Source,
    mailout,
    netinfo::human_bytes,
    service::{Service, Status},
    stalwart::{self, Account, StalwartConfig},
};
use ratatui::{
    Frame,
    crossterm::event::{KeyCode, KeyEvent},
    layout::{Constraint, Layout, Rect},
    style::Style,
    text::{Line, Span},
    widgets::{Cell, Paragraph, Row, Table, TableState, Wrap},
};
use std::time::Instant;
use zeroize::{Zeroize, Zeroizing};

#[derive(Default)]
pub struct MailView {
    pub accounts: Vec<Account>,
    error: String,
    sel: TableState,
    at: Option<Instant>,
}

fn running(app: &App) -> bool {
    matches!(Service::Stalwart.status(&app.home), Status::Running(_))
}

/// Read the accounts when the screen is open, and again every minute.
pub fn autoload(app: &mut App) {
    if app.busy.is_none()
        && app.cfg.stalwart.ready()
        && running(app)
        && app.mail.at.is_none_or(|t| t.elapsed().as_secs() >= 60)
    {
        load(app, None);
    }
}

/// Read the accounts again (also for the Files screen).
pub fn reload(app: &mut App, msg: Option<String>) {
    load(app, msg);
}

fn load(app: &mut App, msg: Option<String>) {
    app.mail.at = Some(Instant::now());
    let c = app.cfg.stalwart.clone();
    app.spawn_job("reading the accounts", move || {
        let r = c.wait().and_then(|_| c.accounts());
        Job::MailAccounts(r.map_err(|e| format!("{e:#}")), msg)
    });
}

pub fn loaded(app: &mut App, r: Result<Vec<Account>, String>, msg: Option<String>) {
    match r {
        Ok(v) => {
            let sel = app.mail.sel.selected().unwrap_or(0);
            app.mail
                .sel
                .select((!v.is_empty()).then(|| sel.min(v.len().saturating_sub(1))));
            app.mail.accounts = v;
            crate::files::accounts_loaded(app);
            app.mail.error.clear();
            if let Some(m) = msg {
                app.say(m, true);
            }
        }
        Err(e) => app.mail.error = e,
    }
}

pub fn draw(app: &mut App, f: &mut Frame, r: Rect) {
    let rows = Layout::vertical([
        Constraint::Length(5),
        Constraint::Min(8),
        Constraint::Length(6),
    ])
    .split(r);
    f.render_widget(svc_card(app, Service::Stalwart, vec![]), rows[0]);
    let c = app.cfg.stalwart.clone();
    let text_line = |t: &str| Line::from(Span::styled(format!("  {t}"), Style::default()));
    if !c.ready() {
        let l = vec![
            Line::raw(""),
            Line::from(Span::styled(
                "  Your own calendars, contacts and files, for you and whoever you give an account.",
                bold(text()),
            )),
            Line::raw(""),
            text_line("They sync with the apps already on your phone and computer."),
            text_line(
                "Press n: Bastion downloads Stalwart (a mail and cloud server written in Rust),",
            ),
            text_line("sets it up, and gives it an address with HTTPS. It takes a few minutes."),
            Line::raw(""),
            Line::from(Span::styled(
                "  Afterwards, m opens it to mail with the outside world.",
                dim(),
            )),
            Line::raw(""),
            hints(&[("n", "set it up"), ("i", "only download")]),
            Line::raw(""),
            Line::from(Span::styled(
                if app.busy.is_some() || app.mail.error.is_empty() {
                    String::new()
                } else {
                    format!("  ✗ {}", app.mail.error)
                },
                Style::default().fg(bad()),
            )),
        ];
        f.render_widget(
            Paragraph::new(l)
                .wrap(Wrap { trim: false })
                .block(panel("Mail & Cloud", true)),
            rows[1],
        );
        log_panel(app, Service::Stalwart, rows[2], f);
        return;
    }
    let mid = Layout::vertical([Constraint::Length(7), Constraint::Min(4)]).split(rows[1]);
    let row = app.cfg.ports.iter().find(|e| {
        e.target == format!("127.0.0.1:{}", c.port) && e.name != bastion_core::mailout::SETUP_ROW
    });
    let (fine, state) = match row {
        Some(e) => bastion_core::auto::status(&app.home, &app.cfg, e),
        None => (
            false,
            "its row on the Ports tab is gone, so nobody can reach it (n puts it back)".into(),
        ),
    };
    f.render_widget(
        Paragraph::new(vec![
            Line::from(vec![
                Span::styled("  address  ", dim()),
                Span::styled(c.public_url(&app.cfg), bold(accent())),
            ]),
            Line::from(vec![
                Span::styled("  state    ", dim()),
                Span::styled(
                    state,
                    Style::default().fg(if fine { good() } else { warn() }),
                ),
            ]),
            Line::from(vec![
                Span::styled("  data     ", dim()),
                Span::styled(
                    StalwartConfig::data_path(&app.home).display().to_string(),
                    dim(),
                ),
            ]),
            Line::from(vec![
                Span::styled("  mail     ", dim()),
                if !c.mail {
                    Span::styled(
                        "only between accounts here. m opens it to the outside world",
                        dim(),
                    )
                } else {
                    let bad_ones = app
                        .health
                        .issues
                        .iter()
                        .filter(|i| i.text.starts_with("mail: "))
                        .count();
                    if bad_ones == 0 {
                        Span::styled(
                            "with the outside world (v details, o still to be delivered)",
                            Style::default().fg(good()),
                        )
                    } else {
                        Span::styled(
                            format!("on, but {bad_ones} problems: press v"),
                            Style::default().fg(warn()),
                        )
                    }
                },
            ]),
            hints(&[
                ("c", "connect a phone or app"),
                ("m", "mail on/off"),
                ("s", "start/stop"),
                ("u", "unblock"),
                ("i", "update Stalwart"),
            ]),
        ])
        .block(panel("Calendars, contacts, files, mail", false)),
        mid[0],
    );
    let title = "Accounts   a add · e password · A administrator on/off · d delete · r reload";
    if !running(app) || !app.mail.error.is_empty() || app.mail.accounts.is_empty() {
        let (t, col) = if !running(app) {
            ("Stopped: press s to start it.".to_string(), warn())
        } else if !app.mail.error.is_empty() {
            (app.mail.error.clone(), bad())
        } else {
            ("looking…".into(), dim_c())
        };
        f.render_widget(
            Paragraph::new(vec![
                Line::raw(""),
                Line::from(Span::styled(format!("  {t}"), Style::default().fg(col))),
            ])
            .wrap(Wrap { trim: false })
            .block(panel(title, true)),
            mid[1],
        );
    } else {
        let body: Vec<Row> = app
            .mail
            .accounts
            .iter()
            .map(|a| {
                Row::new(vec![
                    Cell::from(a.email.clone()).style(bold(text())),
                    Cell::from(a.name.clone()),
                    Cell::from(human_bytes(a.used)).style(dim()),
                    Cell::from(if a.admin { "administrator" } else { "" })
                        .style(Style::default().fg(accent2())),
                ])
            })
            .collect();
        f.render_stateful_widget(
            Table::new(
                body,
                [
                    Constraint::Min(26),
                    Constraint::Length(22),
                    Constraint::Length(10),
                    Constraint::Length(14),
                ],
            )
            .header(Row::new(
                ["Sign-in name", "Name", "Uses", "Role"].map(|h| Cell::from(h).style(dim())),
            ))
            .row_highlight_style(selected())
            .block(panel(title, true)),
            mid[1],
            &mut app.mail.sel,
        );
    }
    log_panel(app, Service::Stalwart, rows[2], f);
}

fn current(app: &App) -> Option<Account> {
    app.mail
        .accounts
        .get(app.mail.sel.selected()?)
        .filter(|_| running(app))
        .cloned()
}

pub fn key(app: &mut App, k: KeyEvent) {
    let ready = app.cfg.stalwart.ready();
    match k.code {
        KeyCode::Char('n') if !ready => return open_setup(app),
        KeyCode::Char('n') => {
            stalwart::sync_row(&mut app.cfg);
            return crate::net::apply_ports(app, "address set up");
        }
        // the state line may ask for it
        KeyCode::Char('D') => return crate::net::open_connect(app, None),
        KeyCode::Char('i') => return svc_install(app, Service::Stalwart, Source::Release),
        _ if !ready => return,
        KeyCode::Char('s') => {
            app.mail.at = None;
            app.mail.accounts.clear();
            return svc_toggle(app, Service::Stalwart);
        }
        _ => {}
    }
    let n = app.mail.accounts.len();
    if nav(&mut app.mail.sel, n, k) {
        return;
    }
    if k.code == KeyCode::Char('c') {
        let url = app.cfg.stalwart.public_url(&app.cfg);
        let who = current(app).map_or(format!("you@{}", app.cfg.stalwart.domain), |a| a.email);
        app.modal = Modal::Text {
            title: "Connect a phone or app (↑/↓ scroll, Esc close)".into(),
            lines: stalwart::how_to_connect(&app.cfg.stalwart, &url, &who),
            scroll: 0,
        };
        return;
    }
    if !running(app) {
        return app.say("start it first (s)", false);
    }
    match k.code {
        KeyCode::Char('m') => ask_switch(app, !app.cfg.stalwart.mail),
        KeyCode::Char('v') | KeyCode::Char('t') if app.cfg.stalwart.mail => {
            let (h, cfg, t) = (
                app.home.clone(),
                app.cfg.clone(),
                k.code == KeyCode::Char('t'),
            );
            app.spawn_job("checking mail", move || {
                if t {
                    let _ = mailout::test(&h);
                }
                let _ = mailout::publish(&h, &cfg);
                let mut l = mailout::report(&h, &cfg);
                if let Ok(v) = mailout::records_text(&cfg) {
                    l.extend([String::new(), "All records, for other DNS providers".into()]);
                    l.extend(v.into_iter().map(|x| format!("  {x}")));
                }
                Job::Checked(l)
            });
        }
        KeyCode::Char('o') => {
            let c = app.cfg.stalwart.clone();
            app.spawn_job("looking at outgoing mail", move || {
                match mailout::waiting(&c) {
                    Err(e) => Job::Failed(format!("{e:#}")),
                    Ok(v) if v.is_empty() => Job::Done(
                        "nothing is waiting: everything was delivered, or came back to its sender"
                            .into(),
                    ),
                    Ok(v) => Job::Checked(
                        v.into_iter()
                            .flat_map(|w| {
                                [
                                    format!("{} → {}", w.from, w.to),
                                    format!("  {}", w.why),
                                    String::new(),
                                ]
                            })
                            .chain(["Stalwart tries again by itself for a few days.".into()])
                            .collect(),
                    ),
                }
            });
        }
        KeyCode::Char('u') => {
            let c = app.cfg.stalwart.clone();
            app.spawn("looking for blocked addresses", move || {
                let v = c.unblock()?;
                Ok(if v.is_empty() {
                    "nobody is blocked".into()
                } else {
                    format!("let in again: {}", v.join(", "))
                })
            });
        }
        KeyCode::Char('r') => load(app, Some("up to date".into())),
        KeyCode::Char('a') => {
            app.modal = Modal::Form(
                FormId::MailAccount,
                Form::new(
                    "New account",
                    vec![
                        Field::text(
                            "Name",
                            "",
                            &format!("anna becomes anna@{}", app.cfg.stalwart.domain),
                        ),
                        Field::text("Full name", "", "optional, e.g. Anna Smith"),
                        Field::secret("Password", PW),
                        Field::secret("Repeat", "same password again"),
                    ],
                ),
            );
        }
        _ => {
            let Some(a) = current(app) else { return };
            match k.code {
                KeyCode::Char('e') | KeyCode::Enter => {
                    app.modal = Modal::Form(
                        FormId::MailPassword(a.id),
                        Form::new(
                            &format!("New password for {}", a.email),
                            vec![
                                Field::secret("Password", PW),
                                Field::secret("Repeat", "same password again"),
                            ],
                        ),
                    );
                }
                KeyCode::Char('A') => {
                    let what = if a.admin {
                        "is an ordinary account now"
                    } else {
                        "is an administrator now"
                    };
                    change(app, format!("{} {what}", a.email), move |c| {
                        c.set_admin(&a.id, !a.admin)
                    });
                }
                KeyCode::Char('d') => {
                    app.modal = Modal::Confirm(
                        format!(
                            "Delete {} with ALL its calendars, contacts, files and mail? This cannot be undone.",
                            a.email
                        ),
                        Action::DeleteMailAccount(a.id),
                    );
                }
                _ => {}
            }
        }
    }
}

fn ask_switch(app: &mut App, on: bool) {
    app.modal = Modal::Confirm(
        if on {
            format!(
                "Open mail to the outside world, as name@{}? Opens ports 25, 465, 993 and adds the DNS records.",
                app.cfg.stalwart.domain
            )
        } else {
            "Close mail to the outside world? Ports are closed and our DNS records removed. Mail stays."
                .into()
        },
        Action::MailSwitch(on),
    );
}

pub fn switch(app: &mut App, on: bool) {
    if app.busy.is_some() {
        // ask again rather than forget it
        ask_switch(app, on);
        return app.say(
            "still busy with something else, answer again in a moment",
            false,
        );
    }
    app.cfg.stalwart.mail = on;
    mailout::sync_rows(&mut app.cfg);
    app.save();
    let (h, cfg) = (app.home.clone(), app.cfg.clone());
    app.spawn_job("setting up mail", move || {
        let cfg = bastion_core::Config::load(&h).unwrap_or(cfg);
        // names and the certificate first: the ports use it
        let changes = bastion_core::auto::provision(&h, &cfg);
        let mut cfg = cfg;
        if !changes.is_empty() {
            changes.apply(&mut cfg);
            let _ = cfg.save(&h);
        }
        let (_, mut more) = bastion_core::ports::sync(&h, &cfg);
        more.extend(bastion_core::router::after_change(&h, &cfg));
        let _ = bastion_core::daemon::start(&h);
        match mailout::switch(&h, &cfg) {
            Ok(mut l) => {
                if !more.is_empty() {
                    l.extend([String::new(), "Also".into()]);
                    l.extend(more.into_iter().map(|m| format!("  {m}")));
                }
                if on {
                    l.extend([
                        String::new(),
                        "Next: Esc, then c shows how to add the account to Thunderbird.".into(),
                    ]);
                }
                Job::Checked(l)
            }
            Err(e) => Job::Failed(format!("mail: {e:#}")),
        }
    });
}

const PW: &str = "a few unusual words; Stalwart refuses weak ones";

pub fn delete(app: &mut App, id: String) {
    change(app, "account deleted".into(), move |c| {
        c.delete_account(&id)
    });
}

/// Do something with the accounts, then show the list again.
fn change(
    app: &mut App,
    done: String,
    f: impl FnOnce(&StalwartConfig) -> Result<()> + Send + 'static,
) {
    if app.busy.is_some() {
        return app.say("busy, try again in a moment", false);
    }
    app.mail.at = Some(Instant::now());
    let c = app.cfg.stalwart.clone();
    app.spawn_job("changing the account", move || match f(&c) {
        Ok(()) => Job::MailAccounts(c.accounts().map_err(|e| format!("{e:#}")), Some(done)),
        Err(e) => Job::Failed(format!("{e:#}")),
    });
}

/// The two password fields, if they agree. The form keeps no copy.
fn passwords(f: &mut Form, at: usize) -> Result<Zeroizing<String>> {
    let a = Zeroizing::new(f.fields[at].value.clone());
    let same = *a == f.fields[at + 1].value;
    need(!a.is_empty(), "type a password")?;
    if !same {
        f.fields[at].value.zeroize();
        f.fields[at + 1].value.zeroize();
    }
    need(same, "the two passwords differ, type them again")?;
    Ok(a)
}

fn open_setup(app: &mut App) {
    // the name Bastion already looks after is the best guess
    let domain = app
        .cfg
        .ddns
        .entries
        .iter()
        .find(|e| e.enabled)
        .map(|e| e.host.trim_start_matches("*.").to_string())
        .unwrap_or_default();
    let host = if domain.is_empty() {
        String::new()
    } else {
        format!("cloud.{domain}")
    };
    app.modal = Modal::Form(
        FormId::MailSetup,
        Form::new(
            "Set up Mail & Cloud",
            vec![
                Field::text(
                    "Address",
                    host,
                    "where you open it; DNS and HTTPS are done for you",
                ),
                Field::text(
                    "Domain",
                    domain,
                    "what comes after the @ in sign-in names. Cannot be changed here later",
                ),
                Field::text("Your name", "", "the first account, e.g. anna"),
                Field::text("Full name", "", "optional, e.g. Anna Smith"),
                Field::secret("Password", PW),
                Field::secret("Repeat", "same password again"),
            ],
        ),
    );
}

pub fn submit_setup(app: &mut App, f: &mut Form) -> Result<()> {
    need(app.busy.is_none(), "busy, try again in a moment")?;
    let c = StalwartConfig {
        hostname: crate::net::site_name(f.get(0))?,
        domain: f.get(1).trim_start_matches('@').to_lowercase(),
        ..app.cfg.stalwart.clone()
    };
    c.validate()?;
    let target = format!("127.0.0.1:{}", c.port);
    need(
        !app.cfg.ports.iter().any(|e| {
            e.kind.by_name() && e.target != target && e.hostname.eq_ignore_ascii_case(&c.hostname)
        }),
        "another row on the Ports tab already uses that address",
    )?;
    let person = stalwart::account_name(f.get(2))?;
    let full = f.get(3).to_string();
    let pw = passwords(f, 4)?;
    if let Some(m) = bastion_core::ports::port_problem(c.port, false) {
        anyhow::bail!("{m}");
    }
    app.mail.error.clear();
    let h = app.home.clone();
    app.spawn_job(
        "setting up Stalwart (downloading takes a while)",
        move || {
            let made = (|| {
                if Service::Stalwart.binary(&h).is_none() {
                    Service::Stalwart.install(&h, Source::Release)?;
                }
                c.setup(&h, &person, &full, &pw)
            })();
            match made {
                Ok(c) => Job::MailReady(Box::new(c)),
                Err(e) => Job::MailAccounts(Err(format!("not set up: {e:#}")), None),
            }
        },
    );
    Ok(())
}

/// Keep the settings, start it, and open the address.
pub fn ready(app: &mut App, c: StalwartConfig) {
    app.cfg.stalwart = c;
    stalwart::sync_row(&mut app.cfg);
    app.save();
    match Service::Stalwart.start(&app.home, &app.cfg) {
        Ok(_) => crate::net::apply_ports(app, "Mail & Cloud is set up; c shows how to connect"),
        Err(e) => app.say(format!("set up, but it does not start: {e:#}"), false),
    }
}

pub fn submit_account(app: &mut App, f: &mut Form) -> Result<()> {
    need(app.busy.is_none(), "busy, try again in a moment")?;
    let name = stalwart::account_name(f.get(0))?;
    let full = f.get(1).to_string();
    let pw = passwords(f, 2)?;
    // right here, so that a weak password can be corrected in the form
    let email = app.cfg.stalwart.add_account(&name, &full, &pw)?;
    load(app, Some(format!("{email} added; c shows how to connect")));
    Ok(())
}

pub fn submit_password(app: &mut App, id: &str, f: &mut Form) -> Result<()> {
    need(app.busy.is_none(), "busy, try again in a moment")?;
    let pw = passwords(f, 0)?;
    app.cfg.stalwart.set_password(id, &pw)?;
    app.say("password changed; app passwords still work", true);
    Ok(())
}
