//! `?`: walkthroughs you can follow and come back to. Steps tick themselves off from the real setup.

use crate::{app::*, theme::*};
use bastion_core::{
    acme, ddns, ports,
    service::{Service, Status},
};
use ratatui::{
    Frame,
    crossterm::event::{KeyCode, KeyEvent},
    layout::{Constraint, Layout, Rect},
    style::Style,
    text::{Line, Span},
    widgets::{Clear, Paragraph, Wrap},
};

struct Step {
    title: &'static str,
    body: &'static str,
    /// `None` = nothing Bastion can check
    done: Option<bool>,
    go: Option<(Module, NetTab)>,
}

fn step(
    title: &'static str,
    done: Option<bool>,
    go: Option<(Module, NetTab)>,
    body: &'static str,
) -> Step {
    Step {
        title,
        body,
        done,
        go,
    }
}

const LESSONS: [&str; 7] = [
    "Host your own page",
    "Put an app online (blog, dashboard...)",
    "Open SSH, a game or another port",
    "Your own VPN (WireGuard)",
    "Host your own git",
    "Keep a name pointed at home",
    "What the words mean",
];

fn steps(app: &App, lesson: usize) -> Vec<Step> {
    let c = &app.cfg;
    let h = &app.home;
    let running = |s: Service| matches!(s.status(h), Status::Running(_));
    let net = |t| Some((Module::Networking, t));
    let git = Some((Module::Git, NetTab::Overview));
    match lesson {
        0 => {
            let site = c
                .ports
                .iter()
                .find(|e| e.active() && e.kind == ports::Kind::Site);
            let https = site.is_some_and(|e| {
                c.certs.iter().any(|x| {
                    x.enabled
                        && x.covers(&e.hostname.to_lowercase())
                        && acme::meta(h, x).is_some_and(|m| m.ok)
                })
            });
            vec![
                step(
                    "Connect your DNS (once)",
                    Some(!c.dns_accounts.is_empty()),
                    net(NetTab::Ports),
                    "On the Ports tab press D. Pick your provider and paste its token.\n\ndynv6: sign in at dynv6.com, open Keys, and create an HTTP token.",
                ),
                step(
                    "Host the page",
                    Some(site.is_some()),
                    net(NetTab::Ports),
                    "On the Ports tab press n.\nAddress: the name, e.g. letter.yourname.dynv6.net\nHeading and Text: what the page says. Leave Folder empty.\nOnline for: pick a time if you only want to share it for a while.\nPassword: if only a friend should see it.\n\nThe name of a site with HTTPS is listed publicly (every certificate is), so a password is what keeps a page private.",
                ),
                step(
                    "Let the proxy use ports 80 and 443",
                    Some(site.is_some() && running(Service::Rpxy)),
                    net(NetTab::Ports),
                    "If the Ports tab says 'Not allowed to use port 80', press F and type your sudo password.\nIf the HTTP proxy is not installed, press i on the HTTP proxy tab first.",
                ),
                step(
                    "Forward the ports on your router",
                    c.router
                        .on()
                        .then(|| bastion_core::router::load_state(h).all_ok()),
                    net(NetTab::Ports),
                    "On the Ports tab press u, then a: Bastion asks the router to do it and keeps it that way.\nIf your router has no UPnP: in its settings forward TCP 80 and 443 to this machine's LAN address (Overview tab). Once for all sites.\nBehind carrier-grade NAT this is not possible; then only visitors with IPv6 can reach you.",
                ),
                step(
                    "Wait for the certificate",
                    Some(https),
                    net(NetTab::Ports),
                    "About a minute; the row then says HTTPS ✓. If the page does not open, press ! and then c.",
                ),
                step(
                    "Make it yours",
                    None,
                    net(NetTab::Ports),
                    "w opens the page in an editor. Or copy a finished website into the folder shown under the table.\nDelete index.html and visitors get a list of the files instead: an easy way to hand someone a few files.",
                ),
            ]
        }
        1 => {
            let webs: Vec<_> = c
                .ports
                .iter()
                .filter(|e| e.enabled && e.kind == ports::Kind::Web)
                .collect();
            let cert = webs.iter().any(|e| {
                c.certs.iter().any(|x| {
                    x.enabled
                        && x.covers(&e.hostname.to_lowercase())
                        && acme::meta(h, x).is_some_and(|m| m.ok)
                })
            });
            vec![
                step(
                    "Have something to show",
                    None,
                    None,
                    "You need a program already serving a web page, and the port it listens on. For example a blog on port 2368 of this machine.",
                ),
                step(
                    "Connect your DNS (once)",
                    Some(!c.dns_accounts.is_empty()),
                    net(NetTab::Ports),
                    "On the Ports tab press D. Pick your provider and paste its token.\n\ndynv6: sign in at dynv6.com, open Keys, and create an HTTP token.",
                ),
                step(
                    "Add the website",
                    Some(!webs.is_empty()),
                    net(NetTab::Ports),
                    "On the Ports tab press a. Leave Type on web.\nAddress: the name people will type, e.g. blog.yourname.dynv6.net\nGoes to: the port from step 1, e.g. 2368\nLeave Automatic on, press Enter.\n\nBastion creates the name, keeps it pointed here and asks for a certificate.",
                ),
                step(
                    "Let the proxy use ports 80 and 443",
                    Some(!webs.is_empty() && running(Service::Rpxy)),
                    net(NetTab::Ports),
                    "If the Ports tab says 'Not allowed to use port 80', press F and type your sudo password.\nIf the HTTP proxy is not installed, press i on the HTTP proxy tab first.",
                ),
                step(
                    "Forward the ports on your router",
                    c.router
                        .on()
                        .then(|| bastion_core::router::load_state(h).all_ok()),
                    net(NetTab::Ports),
                    "On the Ports tab press u, then a: Bastion asks the router to do it and keeps it that way.\nIf your router has no UPnP: in its settings forward TCP 80 and 443 to this machine's LAN address (shown on the Overview tab).\nBehind carrier-grade NAT this is not possible; then only visitors with IPv6 can reach you.",
                ),
                step(
                    "Wait for the certificate",
                    Some(cert),
                    net(NetTab::Ports),
                    "About a minute. The row then reads: DNS ✓ · certificate ✓ · HTTPS ✓.\nIf it shows ✗, or the site does not open, press ! and then c: it follows the site from its name to the app and says which link is broken.",
                ),
            ]
        }
        2 => {
            let own: Vec<_> = c
                .ports
                .iter()
                .filter(|e| e.enabled && !e.kind.by_name())
                .collect();
            let open = own
                .iter()
                .any(|e| matches!(ports::instance_status(h, e.public_port), Status::Running(_)));
            vec![
                step(
                    "Install the L4 proxy",
                    Some(Service::RpxyL4.binary(h).is_some()),
                    net(NetTab::L4),
                    "On the L4 proxy tab press i to download it.",
                ),
                step(
                    "Open the port",
                    Some(!own.is_empty()),
                    net(NetTab::Ports),
                    "On the Ports tab press a.\nType: tcp (SSH, most games) or udp (WireGuard, voice)\nAddress: the public port, e.g. 2222\nGoes to: the real service, e.g. 10.0.0.2:22, or just 22 for this machine.",
                ),
                step(
                    "Check it is open",
                    Some(open),
                    net(NetTab::Ports),
                    "The row reads '● open'. If not, press r and read the message. Ports below 1024 may need F (sudo).",
                ),
                step(
                    "Forward it on your router",
                    c.router
                        .on()
                        .then(|| bastion_core::router::load_state(h).all_ok()),
                    net(NetTab::Ports),
                    "On the Ports tab press u, then a. Without UPnP, in the router's settings: forward the same public port (TCP or UDP) to this machine.",
                ),
            ]
        }
        3 => {
            let ifs = &c.wireguard.interfaces;
            vec![
                step(
                    "Create a tunnel",
                    Some(!ifs.is_empty()),
                    net(NetTab::Wireguard),
                    "On the WireGuard tab press n. The defaults are fine; set Endpoint to your public name and port, e.g. home.yourname.dynv6.net:51820.",
                ),
                step(
                    "Add a phone or laptop",
                    Some(ifs.iter().any(|i| !i.peers.is_empty())),
                    net(NetTab::Wireguard),
                    "Press c and name the device. Enter on it shows a QR code for the WireGuard app.",
                ),
                step(
                    "Switch it on",
                    Some(ifs.iter().any(|i| i.is_up())),
                    net(NetTab::Wireguard),
                    "Press u. This needs root and the wireguard-tools package.",
                ),
                step(
                    "Forward the UDP port",
                    None,
                    None,
                    "On your router forward UDP 51820 (or the port you chose) to this machine.",
                ),
            ]
        }
        4 => vec![
            step(
                "Install girust",
                Some(Service::Girust.binary(h).is_some()),
                git,
                "Open the Git goal (F5) and press i.",
            ),
            step(
                "Start it",
                Some(running(Service::Girust)),
                git,
                "Press s on the Git screen.",
            ),
            step(
                "Create the administrator",
                app.git_inst.map(|i| !i.setup_needed),
                git,
                "Press S and choose a username and password.",
            ),
            step(
                "Give it a name (optional)",
                Some(!c.girust.domain.is_empty()),
                git,
                "Press c and set Domain, e.g. git.yourname.dynv6.net. Without it, open the 'from LAN' address shown on the screen.",
            ),
        ],
        5 => {
            let st = ddns::load_state(h);
            vec![
                step(
                    "Know if you need this",
                    None,
                    None,
                    "Websites added on the Ports tab with Automatic on already do this. This lesson is for any other name, e.g. for reaching SSH or your VPN.",
                ),
                step(
                    "Connect your DNS",
                    Some(!c.dns_accounts.is_empty()),
                    net(NetTab::Ddns),
                    "On the DDNS tab press A (or D on the Ports tab).",
                ),
                step(
                    "Add the name",
                    Some(!c.ddns.entries.is_empty()),
                    net(NetTab::Ddns),
                    "Press a, type the name, e.g. yourname.dynv6.net, and save.",
                ),
                step(
                    "See it working",
                    Some(st.values().any(|s| s.ok)),
                    net(NetTab::Ddns),
                    "The background process updates it (s starts it, i makes it start at boot). The box at the bottom shows what was sent and the answer.",
                ),
            ]
        }
        _ => vec![
            step(
                "DNS and records",
                None,
                None,
                "DNS turns a name like blog.example.org into an address. A record is one line of that phone book: A = IPv4 address, AAAA = IPv6 address, CNAME = 'same as that other name'.",
            ),
            step(
                "DNS account and token",
                None,
                None,
                "The token is a password that lets Bastion edit your DNS for you. You create it on your provider's website and paste it once.",
            ),
            step(
                "Dynamic DNS (DDNS)",
                None,
                None,
                "Home connections change address now and then. Bastion notices and updates the record.",
            ),
            step(
                "Certificate and HTTPS",
                None,
                None,
                "The padlock in the browser. A certificate authority (Let's Encrypt) checks you control the name, then issues one for 90 days. Bastion renews it.",
            ),
            step(
                "Proxy",
                None,
                None,
                "The front door: it receives visitors and passes each to the right program. HTTP proxy chooses by website name; L4 proxy passes any TCP or UDP port.",
            ),
            step(
                "Ports tab and the other tabs",
                None,
                None,
                "Ports is automatic: you say what should be reachable. HTTP proxy, L4 proxy, DDNS, Certs and Zones are the same things by hand, for when you want control.",
            ),
        ],
    }
}

fn first_open(app: &App, lesson: usize) -> usize {
    steps(app, lesson)
        .iter()
        .position(|s| s.done == Some(false))
        .unwrap_or(0)
}

pub fn open(app: &mut App) {
    app.guide.1 = first_open(app, app.guide.0);
    app.modal = Modal::Guide;
}

pub fn key(app: &mut App, k: KeyEvent) {
    let (mut lesson, mut at) = app.guide;
    let n = steps(app, lesson).len();
    match k.code {
        KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('?') => return close(app),
        KeyCode::Right | KeyCode::Char('l') | KeyCode::Tab => {
            lesson = (lesson + 1) % LESSONS.len();
            at = first_open(app, lesson);
        }
        KeyCode::Left | KeyCode::Char('h') | KeyCode::BackTab => {
            lesson = (lesson + LESSONS.len() - 1) % LESSONS.len();
            at = first_open(app, lesson);
        }
        KeyCode::Down | KeyCode::Char('j') => at = (at + 1).min(n - 1),
        KeyCode::Up | KeyCode::Char('k') => at = at.saturating_sub(1),
        KeyCode::Enter => {
            if let Some((m, t)) = steps(app, lesson).get(at).and_then(|s| s.go) {
                app.module = m;
                if m == Module::Networking {
                    app.tab = t;
                }
                return close(app);
            }
        }
        _ => {}
    }
    app.guide = (lesson, at);
    app.modal = Modal::Guide;
}

fn close(app: &mut App) {
    app.modal = Modal::None;
    if !app.cfg.ui.seen_guide {
        app.cfg.ui.seen_guide = true;
        app.save();
    }
}

pub fn draw(app: &App, f: &mut Frame, area: Rect) {
    let (lesson, at) = app.guide;
    let list = steps(app, lesson);
    let w = 84.min(area.width);
    let h = 28.min(area.height);
    let r = Rect {
        x: area.x + (area.width - w) / 2,
        y: area.y + (area.height - h) / 2,
        width: w,
        height: h,
    };
    f.render_widget(Clear, r);
    let block = panel("Guide", true);
    let inner = block.inner(r);
    f.render_widget(block, r);
    let rows = Layout::vertical([
        Constraint::Length(2),
        Constraint::Length(list.len() as u16 + 1),
        Constraint::Min(4),
        Constraint::Length(1),
    ])
    .split(inner);
    f.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(" ‹ ", dim()),
            Span::styled(LESSONS[lesson], bold(accent())),
            Span::styled(
                format!(" ›   lesson {} of {}", lesson + 1, LESSONS.len()),
                dim(),
            ),
        ])),
        rows[0],
    );
    let lines: Vec<Line> = list
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let (mark, c) = match s.done {
                Some(true) => ("✓", good()),
                Some(false) => ("○", warn()),
                None => ("·", dim_c()),
            };
            Line::from(vec![
                Span::styled(if i == at { " ▌" } else { "  " }, bold(accent())),
                Span::styled(format!(" {mark} "), Style::default().fg(c)),
                Span::styled(
                    format!("{}. {}", i + 1, s.title),
                    if i == at {
                        bold(text())
                    } else {
                        Style::default().fg(text())
                    },
                ),
            ])
        })
        .collect();
    f.render_widget(Paragraph::new(lines), rows[1]);
    if let Some(s) = list.get(at) {
        let mut body: Vec<Line> = s.body.lines().map(|l| Line::raw(format!(" {l}"))).collect();
        if s.go.is_some() {
            body.push(Line::raw(""));
            body.push(Line::from(Span::styled(
                " Enter takes you there; ? brings you back.",
                dim(),
            )));
        }
        f.render_widget(Paragraph::new(body).wrap(Wrap { trim: false }), rows[2]);
    }
    f.render_widget(
        Paragraph::new(hints(&[
            ("←/→", "lesson"),
            ("↑/↓", "step"),
            ("Enter", "go there"),
            ("Esc", "close"),
        ])),
        rows[3],
    );
}
