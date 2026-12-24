//! The Containers goal: apps in containers, each with its own address if wanted.

use crate::{
    app::*,
    form::{Field, Form},
    net::{nav, need},
    theme::*,
};
use anyhow::Result;
use bastion_core::{
    apps::{self, App as Box_, READY, Seen},
    engine::{self, EngineConfig, Run},
    netinfo::human_bytes,
};
use ratatui::{
    Frame,
    crossterm::event::{KeyCode, KeyEvent},
    layout::{Constraint, Layout, Rect},
    style::Style,
    text::{Line, Span},
    widgets::{Cell, Clear, Paragraph, Row, Table, TableState, Wrap},
};
use std::{
    sync::mpsc,
    time::{Duration, Instant},
};

#[derive(Default)]
pub struct View {
    pub seen: Option<Seen>,
    at: Option<Instant>,
    pending: Option<mpsc::Receiver<Seen>>,
    sel: TableState,
    /// why the last try with an app failed
    errors: std::collections::BTreeMap<String, String>,
}

/// Look every few seconds while the screen is open, without getting in the way.
pub fn tick(app: &mut App) {
    if let Some(rx) = &app.boxes.pending {
        match rx.try_recv() {
            Ok(s) => {
                app.boxes.seen = Some(s);
                app.boxes.pending = None;
            }
            Err(mpsc::TryRecvError::Disconnected) => app.boxes.pending = None,
            Err(mpsc::TryRecvError::Empty) => {}
        }
        return;
    }
    if app
        .boxes
        .at
        .is_none_or(|t| t.elapsed() >= Duration::from_secs(4))
    {
        app.boxes.at = Some(Instant::now());
        let c = app.cfg.containers.engine.clone();
        let (tx, rx) = mpsc::channel();
        app.boxes.pending = Some(rx);
        std::thread::spawn(move || {
            let _ = tx.send(apps::look(&c, true));
        });
    }
}

pub fn failed(app: &mut App, name: String, why: String) {
    app.say(format!("{name}: {why}"), false);
    app.boxes.errors.insert(name, why);
}

fn cur(app: &App) -> Option<usize> {
    app.boxes
        .sel
        .selected()
        .filter(|i| *i < app.cfg.containers.apps.len())
}

fn address(app: &App, a: &Box_) -> String {
    match app.cfg.proxy.listen_port_tls {
        443 => format!("https://{}", a.hostname),
        p => format!("https://{}:{p}", a.hostname),
    }
}

pub fn draw(app: &mut App, f: &mut Frame, r: Rect) {
    let rows = Layout::vertical([
        Constraint::Length(4),
        Constraint::Min(6),
        Constraint::Length(7),
    ])
    .split(r);
    let seen = app.boxes.seen.clone().unwrap_or_default();
    let ready = !seen.engine.is_empty() && seen.error.is_empty();
    let first = if app.boxes.seen.is_none() {
        Line::from(Span::styled("  looking…", dim()))
    } else if ready {
        Line::from(vec![
            Span::raw(" "),
            pill("● ready", good()),
            Span::styled(format!("  {}", seen.engine), Style::default().fg(text())),
            Span::styled(
                format!(
                    "  ·  {} running, {} in memory",
                    seen.all.iter().filter(|c| c.run == Run::Running).count(),
                    human_bytes(seen.memory.values().sum())
                ),
                dim(),
            ),
        ])
    } else {
        Line::from(vec![
            Span::raw(" "),
            pill("○ not ready", bad()),
            Span::styled(format!("  {}", seen.error), Style::default().fg(bad())),
        ])
    };
    f.render_widget(
        Paragraph::new(vec![
            first,
            if ready || app.boxes.seen.is_none() {
                hints(&[("p", "engine settings"), ("t", "remove unused images")])
            } else {
                hints(&[("i", "install and start Docker"), ("p", "engine settings")])
            },
        ])
        .block(panel("Containers", false)),
        rows[0],
    );
    let list = &app.cfg.containers.apps;
    let title = "Apps   n ready-made · a your own · e edit · space on/off · u update · d remove";
    if list.is_empty() {
        f.render_widget(
            Paragraph::new(vec![
                Line::raw(""),
                Line::from(Span::styled(
                    "  Run other apps here, each closed off in its own container.",
                    bold(text()),
                )),
                Line::raw(""),
                Line::from(
                    "  Press n for a list of ready-made ones: a password manager, notes, news...",
                ),
                Line::from("  Name, HTTPS, updates and backups are taken care of."),
                Line::raw(""),
                Line::from(Span::styled(
                    "  Or a for any other image, e.g. from hub.docker.com.",
                    dim(),
                )),
            ])
            .wrap(Wrap { trim: false })
            .block(panel(title, true)),
            rows[1],
        );
    } else {
        let body: Vec<Row> = list
            .iter()
            .map(|a| {
                let c = seen.of(a);
                let (state, col) = match c {
                    _ if !a.enabled => ("off".to_string(), dim_c()),
                    _ if !ready => ("?".into(), dim_c()),
                    None if app.boxes.errors.contains_key(&a.name) => {
                        ("✗ did not start, see below".into(), bad())
                    }
                    None => ("✗ no container (space twice)".into(), bad()),
                    Some(c) if c.run == Run::Running && !c.status.contains("unhealthy") => {
                        (format!("● {}", c.status), good())
                    }
                    Some(c) => (format!("✗ {} (l shows why)", c.status), bad()),
                };
                let place = if a.hostname.is_empty() {
                    a.publish.join(" ")
                } else {
                    a.hostname.clone()
                };
                Row::new(vec![
                    Cell::from(a.name.clone()).style(bold(text())),
                    Cell::from(place).style(Style::default().fg(accent())),
                    Cell::from(
                        seen.memory
                            .get(&a.container())
                            .map_or(String::new(), |m| human_bytes(*m)),
                    )
                    .style(dim()),
                    Cell::from(state).style(Style::default().fg(col)),
                ])
            })
            .collect();
        f.render_stateful_widget(
            Table::new(
                body,
                [
                    Constraint::Length(16),
                    Constraint::Min(26),
                    Constraint::Length(10),
                    Constraint::Length(30),
                ],
            )
            .header(Row::new(
                ["Name", "Address", "Memory", "State"].map(|h| Cell::from(h).style(dim())),
            ))
            .row_highlight_style(selected())
            .block(panel(title, true)),
            rows[1],
            &mut app.boxes.sel,
        );
    }
    let mut l = vec![];
    if let Some(a) = cur(app).map(|i| &app.cfg.containers.apps[i]) {
        l.push(Line::from(vec![
            Span::styled(format!("  {}", a.image), Style::default().fg(text())),
            Span::styled(
                if a.folders.is_empty() {
                    "   keeps no data".to_string()
                } else {
                    format!("   keeps {}", a.folders.join(", "))
                },
                dim(),
            ),
        ]));
        if let Some(e) = app.boxes.errors.get(&a.name) {
            l.push(Line::from(Span::styled(
                format!("  ✗ {e}"),
                Style::default().fg(bad()),
            )));
        }
        if !a.hostname.is_empty() {
            let row = app.cfg.ports.iter().find(|e| e.name == a.row());
            let (fine, s) = match row {
                Some(e) => bastion_core::auto::status(&app.home, &app.cfg, e),
                None => (false, "no address yet (e, then Enter)".into()),
            };
            l.push(Line::from(vec![
                Span::styled(format!("  {}  ", address(app, a)), bold(accent())),
                Span::styled(s, Style::default().fg(if fine { good() } else { warn() })),
            ]));
        }
        if let Some(r) = READY.iter().find(|r| r.image == a.image) {
            l.push(Line::from(Span::styled(
                format!("  {}", r.note),
                Style::default().fg(warn()),
            )));
        }
        l.push(hints(&[
            ("l", "log"),
            ("R", "restart"),
            ("x", "shell inside"),
        ]));
    }
    let others = seen
        .all
        .iter()
        .filter(|c| !list.iter().any(|a| a.container() == c.name))
        .count();
    if others > 0 {
        l.push(Line::from(Span::styled(
            format!("  {others} more containers were made without Bastion; o lists them."),
            dim(),
        )));
    }
    f.render_widget(
        Paragraph::new(l)
            .wrap(Wrap { trim: false })
            .block(panel("Selected", false)),
        rows[2],
    );
}

pub fn key(app: &mut App, k: KeyEvent) {
    let n = app.cfg.containers.apps.len();
    if n > 0 && app.boxes.sel.selected().is_none_or(|i| i >= n) {
        app.boxes.sel.select(Some(0));
    }
    let up = app
        .boxes
        .seen
        .as_ref()
        .is_some_and(|s| s.error.is_empty() && !s.engine.is_empty());
    match k.code {
        KeyCode::Char('i') if !up => return install(app),
        KeyCode::Char('p') => {
            let e = &app.cfg.containers.engine;
            app.modal = Modal::Form(
                FormId::Engine,
                Form::new(
                    "Container engine",
                    vec![Field::text(
                        "Socket",
                        &e.socket,
                        "Docker, or another program that speaks its API. Empty = Docker's usual place",
                    )],
                ),
            );
            return;
        }
        KeyCode::Char('n') => {
            app.modal = Modal::Ready(0);
            return;
        }
        KeyCode::Char('a') => return open_form(app, None, None),
        KeyCode::Char('t') => {
            app.modal = Modal::Confirm(
                "Remove every image no container uses? Also ones you built or fetched yourself. Data stays."
                    .into(),
                Action::TidyImages,
            );
            return;
        }
        KeyCode::Char('o') => {
            let seen = app.boxes.seen.clone().unwrap_or_default();
            let lines: Vec<String> = seen
                .all
                .iter()
                .filter(|c| {
                    !app.cfg
                        .containers
                        .apps
                        .iter()
                        .any(|a| a.container() == c.name)
                })
                .map(|c| format!("{:<24} {:<34} {}", c.name, c.image, c.status))
                .collect();
            app.modal = Modal::Text {
                title: "Other containers (Bastion leaves them alone)".into(),
                lines: if lines.is_empty() {
                    vec!["none".into()]
                } else {
                    lines
                },
                scroll: 0,
            };
            return;
        }
        _ => {}
    }
    if nav(&mut app.boxes.sel, n, k) {
        return;
    }
    let Some(i) = cur(app) else { return };
    let a = app.cfg.containers.apps[i].clone();
    match k.code {
        KeyCode::Char('e') | KeyCode::Enter => open_form(app, Some(i), None),
        _ if app.busy.is_some() => app.say("busy, try again in a moment", false),
        KeyCode::Char(' ') => {
            app.cfg.containers.apps[i].enabled = !a.enabled;
            make(app, i);
        }
        KeyCode::Char('R') => {
            let c = app.cfg.containers.engine.clone();
            app.spawn("restarting", move || {
                let e = engine::open(&c)?;
                e.stop(&a.container())?;
                e.start(&a.container())?;
                Ok(format!("{} restarted", a.name))
            });
        }
        KeyCode::Char('u') => {
            let cfg = app.cfg.clone();
            app.boxes.errors.remove(&a.name);
            app.spawn_job(
                "updating (downloading may take minutes)",
                move || match apps::update(&cfg, &a) {
                    Ok(m) => Job::Done(m),
                    Err(e) => Job::AppFailed(a.name, format!("not updated: {e:#}")),
                },
            );
        }
        KeyCode::Char('l') => {
            let c = app.cfg.containers.engine.clone();
            app.spawn_job("reading the log", move || {
                match engine::open(&c).and_then(|e| e.logs(&a.container(), 200)) {
                    Ok(l) if l.is_empty() => Job::Done("its log is empty".into()),
                    Ok(l) => Job::Checked(l),
                    Err(e) => Job::Failed(format!("{e:#}")),
                }
            });
        }
        KeyCode::Char('x') => {
            let cmd = engine::open(&app.cfg.containers.engine)
                .ok()
                .and_then(|e| e.shell(&a.container()));
            match cmd {
                Some(cmd) => {
                    app.terms.run(&app.cfg, format!("in {}", a.name), cmd);
                    app.module = Module::Terminal;
                }
                None => app.say("this engine offers no shell", false),
            }
        }
        KeyCode::Char('d') => {
            app.modal = Modal::Form(
                FormId::RemoveApp(a.name.clone()),
                Form::new(
                    &format!("Remove {}", a.name),
                    vec![Field::toggle(
                        "Its data too",
                        false,
                        "no = kept, and there again when you add an app of this name · yes = gone for good",
                    )],
                ),
            );
        }
        _ => {}
    }
}

pub fn tidy(app: &mut App) {
    let c = app.cfg.containers.engine.clone();
    app.spawn("removing unused images", move || {
        let n = engine::open(&c)?.tidy()?;
        Ok(format!("{} freed", human_bytes(n)))
    });
}

/// Install Docker: root is needed once.
fn install(app: &mut App) {
    use bastion_core::selfupdate::{Access, Priv, sudo_state};
    match sudo_state() {
        Access::Direct | Access::Passwordless => run_install(app, Priv::NoPrompt),
        Access::NeedsPassword => {
            app.modal = Modal::Form(
                FormId::SudoDocker,
                Form::new(
                    "sudo password",
                    vec![Field::secret(
                        "Password",
                        "to install and start Docker. Whoever may use Docker can do anything on this machine",
                    )],
                ),
            );
        }
        Access::NoSudo => app.say("sudo is not installed: run Bastion as root instead", false),
    }
}

fn run_install(app: &mut App, how: bastion_core::selfupdate::Priv) {
    app.spawn("installing Docker (this takes a few minutes)", move || {
        engine::install_docker(how)
    });
}

pub fn submit_sudo(app: &mut App, f: &mut Form) -> Result<()> {
    use zeroize::Zeroize;
    let pw = zeroize::Zeroizing::new(f.get(0).to_string());
    f.fields[0].value.zeroize();
    need(!pw.is_empty(), "type your password")?;
    need(app.busy.is_none(), "busy, try again in a moment")?;
    bastion_core::selfupdate::check_password(&pw)?;
    run_install(app, bastion_core::selfupdate::Priv::Password(pw));
    Ok(())
}

pub fn submit_engine(app: &mut App, f: &mut Form) -> Result<()> {
    let s = f.get(0).trim_start_matches("unix://").to_string();
    let c = EngineConfig {
        socket: if s.is_empty() {
            engine::DEFAULT_SOCKET.into()
        } else {
            s
        },
        ..app.cfg.containers.engine.clone()
    };
    need(c.socket.starts_with('/'), "the socket is a full path")?;
    app.cfg.containers.engine = c;
    app.boxes = View::default();
    app.save();
    Ok(())
}

// ------------------------------------------------------------ ready-made

pub fn key_ready(app: &mut App, sel: usize, k: KeyEvent) {
    match k.code {
        KeyCode::Esc | KeyCode::Char('q') => {}
        KeyCode::Down | KeyCode::Char('j') => {
            app.modal = Modal::Ready((sel + 1).min(READY.len() - 1))
        }
        KeyCode::Up | KeyCode::Char('k') => app.modal = Modal::Ready(sel.saturating_sub(1)),
        KeyCode::Enter => open_form(app, None, Some(sel)),
        _ => app.modal = Modal::Ready(sel),
    }
}

pub fn draw_ready(f: &mut Frame, area: Rect, sel: usize) {
    let mut l = vec![Line::raw("")];
    for (i, r) in READY.iter().enumerate() {
        l.push(Line::from(vec![
            Span::styled(if i == sel { " ▌ " } else { "   " }, bold(accent())),
            Span::styled(
                format!("{:<14}", r.name),
                if i == sel {
                    bold(text())
                } else {
                    Style::default()
                },
            ),
            Span::styled(r.about, dim()),
        ]));
    }
    l.push(Line::raw(""));
    l.push(hints(&[
        ("↑/↓", "choose"),
        ("Enter", "set up"),
        ("Esc", "close"),
    ]));
    let w = 96.min(area.width);
    let h = (l.len() as u16 + 2).min(area.height);
    let r = Rect {
        x: area.x + (area.width - w) / 2,
        y: area.y + (area.height - h) / 2,
        width: w,
        height: h,
    };
    f.render_widget(Clear, r);
    f.render_widget(Paragraph::new(l).block(panel("Ready-made apps", true)), r);
}

// ------------------------------------------------------------ the form

fn open_form(app: &mut App, idx: Option<usize>, ready: Option<usize>) {
    let domain = app
        .cfg
        .ddns
        .entries
        .iter()
        .find(|e| e.enabled)
        .map(|e| e.host.trim_start_matches("*.").to_string())
        .unwrap_or_default();
    let a = match (idx, ready.map(|i| &READY[i])) {
        (Some(i), _) => app.cfg.containers.apps[i].clone(),
        (None, Some(r)) => {
            let mut name = r.name.to_string();
            let mut n = 2;
            while app.cfg.containers.apps.iter().any(|a| a.name == name) {
                name = format!("{}-{n}", r.name);
                n += 1;
            }
            let host = if domain.is_empty() {
                String::new()
            } else {
                format!("{name}.{domain}")
            };
            // the address may still be changed in the form: filled in afterwards
            r.app(&name, &host, "{url}")
        }
        (None, None) => Box_ {
            enabled: true,
            ..Default::default()
        },
    };
    app.modal = Modal::Form(
        FormId::Container(idx),
        Form::new(
            &if idx.is_some() {
                format!("Edit {}", a.name)
            } else {
                "New app".to_string()
            },
            vec![
                Field::text(
                    "Name",
                    &a.name,
                    "short, e.g. notes. Cannot be changed later",
                ),
                Field::text("Image", &a.image, "e.g. traefik/whoami:latest"),
                Field::text(
                    "Address",
                    &a.hostname,
                    "where you open it, e.g. notes.example.org · empty = no web page",
                ),
                Field::text(
                    "Web port",
                    if a.port == 0 {
                        String::new()
                    } else {
                        a.port.to_string()
                    },
                    "its web page's port inside the container, see the image's page",
                ),
                Field::text(
                    "Data",
                    a.folders.join(" "),
                    "folders to keep, e.g. /data · or one of yours: /srv/music:/music",
                ),
                Field::text(
                    "Settings",
                    join_env(&a.env),
                    "NAME=value, separated by spaces; quotes around values with spaces",
                ),
                Field::text(
                    "More ports",
                    a.publish.join(" "),
                    "open to everybody, past any firewall: 2222:22 53:53/udp",
                ),
                Field::text("Command", &a.command, "usually empty"),
                Field::text(
                    "Memory",
                    if a.memory_mb == 0 {
                        String::new()
                    } else {
                        a.memory_mb.to_string()
                    },
                    "the most it may use, in MiB · empty = no limit",
                ),
            ],
        ),
    );
}

/// In a form it is one line.
fn join_env(v: &[String]) -> String {
    v.iter()
        .map(|e| {
            if e.contains(char::is_whitespace) {
                if e.contains('"') {
                    format!("'{e}'")
                } else {
                    format!("\"{e}\"")
                }
            } else {
                e.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn submit(app: &mut App, idx: Option<usize>, f: &mut Form) -> Result<()> {
    need(app.busy.is_none(), "busy, try again in a moment")?;
    let old = idx.map(|i| app.cfg.containers.apps[i].clone());
    let num = |s: &str, what: &str| -> Result<u64> {
        if s.is_empty() {
            return Ok(0);
        }
        s.parse()
            .map_err(|_| anyhow::anyhow!("{what} must be a number"))
    };
    let hostname = if f.get(2).is_empty() {
        String::new()
    } else {
        crate::net::site_name(f.get(2))?
    };
    let mut a = Box_ {
        name: f.get(0).to_lowercase(),
        image: f.get(1).to_string(),
        hostname,
        port: u16::try_from(num(f.get(3), "the web port")?)
            .map_err(|_| anyhow::anyhow!("a port is at most 65535"))?,
        folders: apps::words(f.get(4)),
        env: apps::words(f.get(5)),
        publish: apps::words(f.get(6)),
        command: f.get(7).to_string(),
        memory_mb: num(f.get(8), "the memory")?,
        ..old.clone().unwrap_or(Box_ {
            enabled: true,
            ..Default::default()
        })
    };
    let url = if a.hostname.is_empty() {
        String::new()
    } else {
        address(app, &a)
    };
    for e in &mut a.env {
        *e = e.replace("{url}", &url);
    }
    a.validate()?;
    need(
        old.as_ref().is_none_or(|o| o.name == a.name),
        "the name cannot be changed, its data belongs to it: remove the app and add it anew",
    )?;
    need(
        idx.is_some() || !app.cfg.containers.apps.iter().any(|x| x.name == a.name),
        "there is an app of that name",
    )?;
    need(
        a.hostname.is_empty()
            || !app.cfg.ports.iter().any(|e| {
                e.name != a.row()
                    && e.kind.by_name()
                    && e.hostname.eq_ignore_ascii_case(&a.hostname)
            }),
        "another row on the Ports tab already uses that address",
    )?;
    if a.port != 0 && a.host_port == 0 {
        a.host_port = apps::free_port(&app.cfg)?;
    }
    // ports somebody else has already would only fail later
    let before: Vec<String> = old.map(|o| o.publish).unwrap_or_default();
    for p in a.publish.iter().filter(|p| !before.contains(p)) {
        let (here, _, udp) = apps::parse_port(p)?;
        if let Some(m) = bastion_core::ports::port_problem(here, udp)
            .filter(|_| !bastion_core::ports::port_denied(here))
        {
            anyhow::bail!("{m}");
        }
    }
    let i = match idx {
        Some(i) => {
            app.cfg.containers.apps[i] = a;
            i
        }
        None => {
            // data of an app of this name that was removed
            a.generation = app.cfg.containers.kept.remove(&a.name).unwrap_or(0);
            app.cfg.containers.apps.push(a);
            app.cfg.containers.apps.len() - 1
        }
    };
    app.boxes.sel.select(Some(i));
    make(app, i);
    Ok(())
}

/// Save, make the container as described, then the address.
fn make(app: &mut App, i: usize) {
    apps::sync_rows(&mut app.cfg);
    app.save();
    let (h, cfg) = (app.home.clone(), app.cfg.clone());
    let a = cfg.containers.apps[i].clone();
    app.boxes.at = None;
    app.boxes.errors.remove(&a.name);
    app.spawn_job("setting it up (downloading may take minutes)", move || {
        let done = match apps::apply(&cfg, &a) {
            Ok(m) => m,
            Err(e) => return Job::AppFailed(a.name.clone(), format!("{e:#}")),
        };
        let changes = bastion_core::auto::provision(&h, &cfg);
        let mut cfg = cfg;
        changes.apply(&mut cfg);
        let (ok, mut lines) = bastion_core::ports::sync(&h, &cfg);
        lines.extend(bastion_core::router::after_change(&h, &cfg));
        lines.insert(0, done);
        Job::Provisioned {
            changes,
            ok,
            text: lines.join(" · "),
        }
    });
}

pub fn submit_remove(app: &mut App, name: &str, f: &mut Form) -> Result<()> {
    need(app.busy.is_none(), "busy, try again in a moment")?;
    let Some(i) = app.cfg.containers.apps.iter().position(|a| a.name == name) else {
        return Ok(());
    };
    let data = f.yes(0);
    let a = app.cfg.containers.apps[i].clone();
    // first the container: when that fails, the app must not be forgotten
    let (h, cfg) = (app.home.clone(), app.cfg.clone());
    app.boxes.at = None;
    app.spawn_job("removing it", move || {
        let done = match apps::remove(&cfg, &a, data) {
            Ok(m) => m,
            Err(e) => return Job::Failed(format!("{}: {e:#}", a.name)),
        };
        // from what is saved now, which may have changed meanwhile
        let r = bastion_core::Config::load(&h).and_then(|mut c| {
            apps::forget(&mut c, &a.name, data);
            bastion_core::auto::provision(&h, &c).apply(&mut c);
            c.save(&h)?;
            Ok(c)
        });
        match r {
            Ok(c) => {
                let _ = bastion_core::ports::sync(&h, &c);
                bastion_core::router::after_change(&h, &c);
                Job::Done(done)
            }
            Err(e) => Job::Failed(format!("{done}, but: {e:#}")),
        }
    });
    Ok(())
}
