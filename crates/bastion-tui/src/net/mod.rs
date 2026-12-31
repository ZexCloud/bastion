mod certs;
mod ddns;
mod dns;
pub mod groups;
mod l4;
mod ns;
mod overview;
mod ports;
mod proxy;
pub mod router;
mod sites;
mod wg;
mod zones;
pub use ports::{apply as apply_ports, open_connect, site_name};
pub use zones::{ZonesView, autoload as zones_autoload};

use crate::{app::*, form::Form, theme::*};
use anyhow::{Result, bail};
use bastion_core::{
    install::Source,
    service::{Service, Status},
};
use ratatui::{
    Frame,
    crossterm::event::{KeyCode, KeyEvent},
    layout::{Constraint, Layout, Rect},
    style::Style,
    text::{Line, Span},
    widgets::{Paragraph, TableState},
};

pub fn draw(app: &mut App, f: &mut Frame, r: Rect) {
    groups::reselect(app);
    let rows = Layout::vertical([Constraint::Length(2), Constraint::Min(5)]).split(r);
    let titles: Vec<String> = NetTab::ALL.iter().map(|t| t.title().into()).collect();
    let idx = NetTab::ALL.iter().position(|t| *t == app.tab).unwrap();
    crate::tabs::draw(f, rows[0], &titles, idx);
    if app.tab == NetTab::Overview || groups::class(app.tab).is_some() {
        f.render_widget(
            Paragraph::new(groups::status_line(app)),
            Rect {
                y: rows[0].y + 1,
                height: 1,
                ..rows[0]
            },
        );
    }
    match app.tab {
        NetTab::Overview => overview::draw(app, f, rows[1]),
        NetTab::Ports => ports::draw(app, f, rows[1]),
        NetTab::Proxy => proxy::draw(app, f, rows[1]),
        NetTab::L4 => l4::draw(app, f, rows[1]),
        NetTab::Wireguard => wg::draw(app, f, rows[1]),
        NetTab::Dns => dns::draw(app, f, rows[1]),
        NetTab::Nameserver => ns::draw(app, f, rows[1]),
        NetTab::Ddns => ddns::draw(app, f, rows[1]),
        NetTab::Certs => certs::draw(app, f, rows[1]),
        NetTab::Zones => zones::draw(app, f, rows[1]),
    }
}

pub fn key(app: &mut App, k: KeyEvent) {
    groups::reselect(app);
    let idx = NetTab::ALL.iter().position(|t| *t == app.tab).unwrap() as i32;
    let n = NetTab::ALL.len() as i32;
    match k.code {
        KeyCode::Right | KeyCode::Char('l') => {
            app.tab = NetTab::ALL[((idx + 1) % n) as usize];
            return;
        }
        KeyCode::Left | KeyCode::Char('h') => {
            app.tab = NetTab::ALL[((idx + n - 1) % n) as usize];
            return;
        }
        KeyCode::Char(c @ '1'..='9') => {
            app.tab = NetTab::ALL[c as usize - '1' as usize];
            return;
        }
        KeyCode::Char('g') => return groups::open(app),
        KeyCode::Char('G') => return groups::assign(app),
        KeyCode::Char('0') => {
            app.tab = NetTab::ALL[9];
            return;
        }
        _ => {}
    }
    match app.tab {
        NetTab::Overview => overview::key(app, k),
        NetTab::Ports => ports::key(app, k),
        NetTab::Proxy => proxy::key(app, k),
        NetTab::L4 => l4::key(app, k),
        NetTab::Wireguard => wg::key(app, k),
        NetTab::Dns => dns::key(app, k),
        NetTab::Nameserver => ns::key(app, k),
        NetTab::Ddns => ddns::key(app, k),
        NetTab::Certs => certs::key(app, k),
        NetTab::Zones => zones::key(app, k),
    }
}

pub fn submit(app: &mut App, id: &FormId, form: &mut Form) -> Result<()> {
    match id {
        FormId::App(i) => proxy::submit_app(app, *i, form),
        FormId::ProxySettings => proxy::submit_settings(app, form),
        FormId::Route(i) => l4::submit_route(app, *i, form),
        FormId::L4Settings => l4::submit_settings(app, form),
        FormId::WgIface => wg::submit_iface(app, form),
        FormId::WgClient(i) => wg::submit_client(app, *i, form),
        FormId::DnsCustom => dns::submit_custom(app, form),
        FormId::NsZone => ns::submit_zone(app, form),
        FormId::NsRecord(z, r) => ns::submit_record(app, *z, *r, form),
        FormId::NsSettings => ns::submit_settings(app, form),
        FormId::HomeDns => ns::submit_home(app, form),
        FormId::DdnsAccount(i) => ddns::submit_account(app, *i, form),
        FormId::DdnsEntry(i) => ddns::submit_entry(app, *i, form),
        FormId::Cert(i) => certs::submit(app, *i, form),
        FormId::Updates => crate::updates::submit(app, form),
        FormId::Sudo(u) => crate::updates::submit_password(app, u, form),
        FormId::RemoteRec(i) => zones::submit_record(app, *i, form),
        FormId::Proof => zones::submit_proof(app, form),
        FormId::RemoteZone => zones::submit_zone(app, form),
        FormId::ConnectDns(then_add) => ports::submit_connect(app, *then_add, form),
        FormId::SudoService => crate::updates::submit_service(app, form),
        FormId::Account => crate::account::submit(app, form),
        FormId::Members => crate::account::submit_members(app, form),
        FormId::SudoTunnel(a, n) => wg::submit_sudo(app, a, n, form),
        FormId::SudoPorts => ports::submit_sudo(app, form),
        FormId::Site(i) => sites::submit(app, *i, form),
        FormId::Group(c, i) => groups::submit_assign(app, *c, *i, form),
        FormId::GroupRename(old) => groups::submit_rename(app, old, form),
        FormId::Port(i) => ports::submit(app, *i, form),
        FormId::DdnsSettings => ddns::submit_settings(app, form),
        FormId::IfaceFilter => overview::submit_filter(app, form),
        FormId::ThemeColors => submit_theme_colors(app, form),
        FormId::GitSettings => crate::git::submit_settings(app, form),
        FormId::BackupSettings => crate::backups::submit_settings(app, form),
        FormId::RemoteKind => crate::remotes::submit_kind(app, form),
        FormId::Remote(k, i) => crate::remotes::submit(app, *k, *i, form),
        FormId::Restore(p) => crate::backups::submit_restore(app, p, form),
        FormId::Container(i) => crate::containers::submit(app, *i, form),
        FormId::Engine => crate::containers::submit_engine(app, form),
        FormId::SudoDocker => crate::containers::submit_sudo(app, form),
        FormId::RemoveApp(n) => crate::containers::submit_remove(app, n, form),
        FormId::PluginAdd => crate::plugins::submit_add(app, form),
        FormId::Buckets => crate::plugins::submit_buckets(app, form),
        FormId::PluginSettings(p) => crate::plugins::submit_settings(app, p, form),
        FormId::RemovePlugin(p) => crate::plugins::submit_remove(app, p, form),
        FormId::Plugin(p, id, keys) => crate::plugins::submit_form(app, p, id, keys, form),
        FormId::NewFolder => crate::files::submit_folder(app, form),
        FormId::PutFile => crate::files::submit_put(app, form),
        FormId::GetFile(i) => crate::files::submit_get(app, i, form),
        FormId::RenameFile(old) => crate::files::submit_rename(app, old, form),
        FormId::FileLimit => crate::files::submit_limit(app, form),
        FormId::Quota(id) => crate::files::submit_quota(app, id, form),
        FormId::MailSetup => crate::mail::submit_setup(app, form),
        FormId::MailAccount => crate::mail::submit_account(app, form),
        FormId::MailPassword(id) => crate::mail::submit_password(app, id, form),
        FormId::GitSetup => crate::git::submit_setup(app, form),
        FormId::GitPromote => crate::git::submit_promote(app, form),
    }
}

pub fn run_action(app: &mut App, a: Action) {
    match a {
        Action::DeleteApp(i) => {
            if i < app.cfg.proxy.apps.len() {
                app.cfg.proxy.apps.remove(i);
                proxy::applied(app);
            }
        }
        Action::DeleteRoute(i) => {
            if i < app.cfg.l4.routes.len() {
                app.cfg.l4.routes.remove(i);
                l4::applied(app);
            }
        }
        Action::DeleteIface(i) => {
            if i < app.cfg.wireguard.interfaces.len() {
                app.cfg.wireguard.interfaces.remove(i);
                app.save();
                app.say("interface removed from Bastion (a running tunnel stays up until you bring it down)", true);
            }
        }
        Action::DeleteZone(i) => {
            if i < app.cfg.nameserver.zones.len() {
                app.cfg.nameserver.zones.remove(i);
                ns::applied(app);
            }
        }
        Action::DeleteRecord(z, r) => {
            if let Some(zone) = app.cfg.nameserver.zones.get_mut(z) {
                if r < zone.records.len() {
                    zone.records.remove(r);
                    zone.bump_serial();
                }
            }
            ns::applied(app);
        }
        Action::DeleteAccount(i) => {
            if i < app.cfg.dns_accounts.len() {
                let name = app.cfg.dns_accounts.remove(i).name;
                let used = app
                    .cfg
                    .ddns
                    .entries
                    .iter()
                    .filter(|e| e.account == name)
                    .count();
                app.save();
                app.say(
                    if used > 0 {
                        format!("account removed; {used} hostname(s) still point at it and will fail until you pick another")
                    } else {
                        "account removed".to_string()
                    },
                    used == 0,
                );
            }
        }
        Action::DeleteCert(i) => {
            if i < app.cfg.certs.len() {
                let name = app.cfg.certs.remove(i).name;
                let used = app.cfg.proxy.apps.iter().any(|a| matches!(&a.tls, bastion_core::proxy::Tls::Managed { cert } if *cert == name));
                app.save();
                if used {
                    app.say("removed, but a site still uses it as 'managed cert'", false);
                }
            }
        }
        Action::CertOff(i) => certs::switch(app, i, false),
        Action::DeletePort(i) => {
            if i < app.cfg.ports.len() {
                app.cfg.ports.remove(i);
                ports::apply(app, "closed");
            }
        }
        Action::Restore(set, want) => crate::backups::restore(app, *set, want),
        Action::MailSwitch(on) => crate::mail::switch(app, on),
        Action::Plugin(p, id) => crate::plugins::confirmed(app, &p, id),
        Action::TidyImages => crate::containers::tidy(app),
        Action::ForgetRemote(n) => crate::remotes::forget(app, &n),
        Action::DeleteFile(name) => crate::files::delete(app, name),
        Action::DeleteMailAccount(id) => crate::mail::delete(app, id),
        Action::DeleteRemoteRec(i) => zones::delete_record(app, i),
        Action::DeleteRemoteZone(i) => zones::delete_zone(app, i),
        Action::DeleteDdns(i) => {
            if i < app.cfg.ddns.entries.len() {
                app.cfg.ddns.entries.remove(i);
                app.save();
            }
        }
        Action::SelfUpdate(u) => {
            use bastion_core::selfupdate::{Access, Priv};
            match bastion_core::selfupdate::access() {
                Access::Direct => crate::updates::run(app, u, Priv::Direct),
                Access::Passwordless => crate::updates::run(app, u, Priv::NoPrompt),
                Access::NeedsPassword => crate::updates::ask_password(app, u),
                Access::NoSudo => app.say(
                    "Bastion's folder needs root and sudo is not installed: run Bastion as root to update",
                    false,
                ),
            }
        }
        Action::Quit => app.quit = true,
        Action::DeletePeer(i, p) => {
            if let Some(ifc) = app.cfg.wireguard.interfaces.get_mut(i) {
                if p < ifc.peers.len() {
                    ifc.peers.remove(p);
                }
            }
            wg::rewrite(app, i);
        }
    }
    clamp(app);
}

pub fn clamp(app: &mut App) {
    fn fix(s: &mut TableState, len: usize) {
        s.select(if len == 0 {
            None
        } else {
            Some(s.selected().unwrap_or(0).min(len - 1))
        });
    }
    fix(&mut app.sel_app, app.cfg.proxy.apps.len());
    fix(&mut app.sel_ddns, app.cfg.ddns.entries.len());
    fix(&mut app.sel_acct, app.cfg.dns_accounts.len());
    fix(&mut app.sel_cert, app.cfg.certs.len());
    fix(&mut app.sel_port, app.cfg.ports.len());
    fix(&mut app.sel_zone, app.cfg.nameserver.zones.len());
    let z = app.sel_zone.selected().unwrap_or(0);
    fix(
        &mut app.sel_rec,
        app.cfg
            .nameserver
            .zones
            .get(z)
            .map_or(0, |z| z.records.len()),
    );
    fix(&mut app.sel_route, app.cfg.l4.routes.len());
    fix(&mut app.sel_iface, app.cfg.wireguard.interfaces.len());
    fix(
        &mut app.sel_peer,
        app.cfg
            .wireguard
            .interfaces
            .get(app.sel_iface.selected().unwrap_or(0))
            .map_or(0, |i| i.peers.len()),
    );
}

/// Move a selection up/down with Up/Down/j/k. Returns true if the key was consumed.
pub fn nav(s: &mut TableState, len: usize, k: KeyEvent) -> bool {
    if len == 0 {
        return false;
    }
    let cur = s.selected().unwrap_or(0);
    match k.code {
        KeyCode::Down | KeyCode::Char('j') => s.select(Some((cur + 1).min(len - 1))),
        KeyCode::Up | KeyCode::Char('k') => s.select(Some(cur.saturating_sub(1))),
        _ => return false,
    }
    true
}

pub fn svc_toggle(app: &mut App, svc: Service) {
    match svc.status(&app.home) {
        Status::Running(_) => match svc.stop(&app.home) {
            Ok(()) => app.say(format!("{} stopped", svc.id()), true),
            Err(e) => app.say(format!("{e:#}"), false),
        },
        Status::Stopped => match svc.start(&app.home, &app.cfg) {
            Ok(p) => app.say(
                format!(
                    "{} started (pid {p}); it keeps running if you close the dashboard",
                    svc.id()
                ),
                true,
            ),
            Err(e) => app.say(format!("{e:#}"), false),
        },
    }
}

pub fn svc_install(app: &mut App, svc: Service, src: Source) {
    let h = app.home.clone();
    let what = match src {
        Source::Release => format!("downloading {}", svc.id()),
        Source::Git => format!("building {} from source (this takes a while)", svc.id()),
    };
    app.spawn(&what, move || svc.install(&h, src));
}

/// The status card shared by both proxy tabs.
pub fn svc_card(app: &App, svc: Service, extra: Vec<Span<'static>>) -> Paragraph<'static> {
    let st = svc.status(&app.home);
    let (pill_s, detail) = match st {
        Status::Running(pid) => (
            pill("● running", good()),
            format!(
                "  pid {pid} · up {}",
                svc.uptime(&app.home).map(dur).unwrap_or_default()
            ),
        ),
        Status::Stopped => (pill("○ stopped", bad()), String::new()),
    };
    let bin = match svc.binary(&app.home) {
        Some(p) => Span::styled(
            match svc.installed_from(&app.home) {
                Some(v) => format!("{}  ·  {v}", p.display()),
                None => p.display().to_string(),
            },
            dim(),
        ),
        None => Span::styled(
            "not installed: i = download release · I = build from source",
            bold(warn()),
        ),
    };
    let mut l1 = vec![
        Span::raw(" "),
        pill_s,
        Span::styled(detail, Style::default().fg(text())),
    ];
    l1.extend(extra);
    let l2 = Line::from(vec![Span::styled(" binary  ", dim()), bin]);
    let l3 = Line::from(vec![
        Span::styled(" config  ", dim()),
        Span::styled(
            format!(
                "{} ({})",
                svc.config_path(&app.home).display(),
                if svc.hot_reloads() {
                    "auto-reloaded"
                } else {
                    "restarted on change"
                }
            ),
            dim(),
        ),
    ]);
    Paragraph::new(vec![Line::from(l1), l2, l3]).block(panel(svc.title(), true))
}

pub fn log_panel(app: &App, svc: Service, r: Rect, f: &mut Frame) {
    let n = r.height.saturating_sub(2) as usize;
    let lines = svc.tail_log(&app.home, n);
    let body: Vec<Line> = if lines.is_empty() {
        vec![Line::from(Span::styled(" no log output yet", dim()))]
    } else {
        lines
            .into_iter()
            .map(|l| {
                let c = if l.contains("ERROR") || l.contains("error") {
                    bad()
                } else if l.contains("WARN") {
                    warn()
                } else {
                    dim_c()
                };
                Line::from(Span::styled(format!(" {l}"), Style::default().fg(c)))
            })
            .collect()
    };
    f.render_widget(
        Paragraph::new(body).block(panel(format!("{} log", svc.id()), false)),
        r,
    );
}

pub fn csv(s: &str) -> Vec<String> {
    s.split([',', ' '])
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(String::from)
        .collect()
}

pub fn need(cond: bool, msg: &str) -> Result<()> {
    if cond { Ok(()) } else { bail!("{msg}") }
}

const CUSTOM: [&str; 9] = [
    "accent", "accent2", "good", "warn", "bad", "text", "dim", "bg", "panel",
];

/// The "custom colours" form: pick a base theme and change single colours (hex like #66d9e8).
pub fn open_theme_colors(app: &mut App) {
    let base = if crate::theme::preset(&app.cfg.ui.theme).is_some() {
        app.cfg.ui.theme.clone()
    } else {
        "dark".into()
    };
    let names: Vec<&str> = crate::theme::PRESETS.iter().map(|(n, _)| *n).collect();
    let pal = crate::theme::current();
    let mut fields = vec![crate::form::Field::choice(
        "Base theme",
        &names,
        &base,
        "start from this preset; the colours below are changes on top of it",
    )];
    for n in CUSTOM {
        let v = app
            .cfg
            .ui
            .colors
            .get(n)
            .cloned()
            .unwrap_or_else(|| pal.get(n).map(crate::theme::to_hex).unwrap_or_default());
        fields.push(crate::form::Field::text(
            n,
            v,
            "hex like #66d9e8, or 'reset' for the terminal's own colour",
        ));
    }
    app.modal = Modal::Form(FormId::ThemeColors, Form::new("Custom colours", fields));
}

fn submit_theme_colors(app: &mut App, f: &mut Form) -> Result<()> {
    let base = f.get(0).to_string();
    let Some(basepal) = crate::theme::preset(&base) else {
        bail!("unknown base theme");
    };
    let mut colors = std::collections::BTreeMap::new();
    for (i, n) in CUSTOM.iter().enumerate() {
        let v = f.get(i + 1);
        let Some(c) = crate::theme::parse_hex(v) else {
            bail!("{n}: '{v}' is not a colour (use #rrggbb)");
        };
        if basepal.get(n) != Some(c) {
            colors.insert(n.to_string(), crate::theme::to_hex(c));
        }
    }
    app.cfg.ui.theme = base;
    app.cfg.ui.colors = colors;
    let _ = crate::theme::apply(&app.cfg.ui.theme, &app.cfg.ui.colors);
    app.save();
    app.say("colours saved", true);
    Ok(())
}
