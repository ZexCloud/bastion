use super::*;
use crate::form::Field;
use bastion_core::wg::{self, Interface};
use ratatui::widgets::{Cell, List, ListItem, Row, Table};

fn cur(app: &App) -> Option<usize> {
    app.sel_iface
        .selected()
        .filter(|i| *i < app.cfg.wireguard.interfaces.len())
}

pub fn draw(app: &mut App, f: &mut Frame, r: Rect) {
    let n = app.tunnels.len();
    let h = (n.clamp(1, 6) as u16 + 3).min(r.height / 4);
    // managed section: tunnel details (7) + peer table (header + borders + peers), no taller
    let peers = cur(app)
        .map(|i| app.cfg.wireguard.interfaces[i].peers.len())
        .unwrap_or(0)
        .clamp(1, 8) as u16;
    let want = if cur(app).is_none() { 6 } else { 7 + 3 + peers }
        .max(app.cfg.wireguard.interfaces.len() as u16 + 2)
        .max(6);
    let rows = Layout::vertical([
        Constraint::Length(want.min(r.height.saturating_sub(h))),
        Constraint::Length(h),
        Constraint::Min(0),
    ])
    .split(r);
    draw_managed(app, f, rows[0]);
    draw_detected(app, f, rows[1]);
}

fn draw_detected(app: &App, f: &mut Frame, r: Rect) {
    let title = "Other VPNs found on this machine   , . pick · x status";
    if app.tunnels.is_empty() {
        f.render_widget(
            Paragraph::new(Line::from(Span::styled(
                " none: looks for Tailscale, NetBird, ZeroTier, Nebula, Mullvad, NordVPN, WARP and other wg interfaces",
                dim(),
            )))
            .block(panel(title, false)),
            r,
        );
        return;
    }
    let head = Row::new(
        [
            "",
            "Interface",
            "VPN",
            "Kind",
            "Address",
            "↓ in",
            "↑ out",
            "Daemon",
        ]
        .map(|h| Cell::from(h).style(dim())),
    );
    let body: Vec<Row> = app
        .tunnels
        .iter()
        .enumerate()
        .map(|(i, t)| {
            let ifc = app.ifaces.iter().find(|x| x.name == t.iface);
            let up = if t.iface.is_empty() {
                t.daemon == Some(true)
            } else {
                ifc.is_some_and(|x| x.up)
            };
            let (rx, tx) = app.rates.get(&t.iface).copied().unwrap_or((0, 0));
            let daemon = match t.daemon {
                Some(true) => Span::styled("running", Style::default().fg(good())),
                Some(false) => Span::styled("not running", Style::default().fg(warn())),
                None => Span::styled("-", dim()),
            };
            let row = Row::new(vec![
                Cell::from(Span::styled(
                    if up { "●" } else { "○" },
                    Style::default().fg(if up { good() } else { dim_c() }),
                )),
                Cell::from(if t.iface.is_empty() {
                    "(none)".into()
                } else {
                    t.iface.clone()
                })
                .style(bold(text())),
                Cell::from(t.vendor).style(Style::default().fg(accent())),
                Cell::from(if t.kernel_wireguard {
                    "kernel wg"
                } else {
                    "userspace"
                })
                .style(dim()),
                Cell::from(match ifc {
                    Some(x) => x.addrs.first().cloned().unwrap_or_default(),
                    None => "no interface (userspace mode): x for status".into(),
                }),
                Cell::from(rate(rx)).style(Style::default().fg(accent())),
                Cell::from(rate(tx)).style(Style::default().fg(accent2())),
                Cell::from(daemon),
            ]);
            if i == app.sel_tunnel {
                row.style(selected())
            } else {
                row
            }
        })
        .collect();
    f.render_widget(
        Table::new(
            body,
            [
                Constraint::Length(2),
                Constraint::Length(14),
                Constraint::Length(12),
                Constraint::Length(10),
                Constraint::Min(18),
                Constraint::Length(11),
                Constraint::Length(11),
                Constraint::Length(12),
            ],
        )
        .header(head)
        .block(panel(title, false)),
        r,
    );
}

fn draw_managed(app: &mut App, f: &mut Frame, r: Rect) {
    let cols = Layout::horizontal([Constraint::Length(26), Constraint::Min(30)]).split(r);
    let ifs = &app.cfg.wireguard.interfaces;
    let vis = groups::shown(app, bastion_core::groups::Class::Tunnel);
    let items: Vec<ListItem> = ifs
        .iter()
        .enumerate()
        .filter(|(i, _)| vis.contains(i))
        .map(|(i, x)| {
            let up = x.is_up();
            let on = Some(i) == app.sel_iface.selected();
            ListItem::new(Line::from(vec![
                Span::styled(
                    if up { " ● " } else { " ○ " },
                    Style::default().fg(if up { good() } else { dim_c() }),
                ),
                Span::styled(format!("{:<8}", x.name), bold(text())),
                Span::styled(format!("{} peers", x.peers.len()), dim()),
            ]))
            .style(if on { selected() } else { Style::default() })
        })
        .collect();
    let empty = items.is_empty();
    f.render_widget(
        List::new(items).block(panel("Tunnels   n new · [ ] pick", false)),
        cols[0],
    );

    let Some(i) = cur(app) else {
        let _ = empty;
        if groups::nothing(
            app,
            f,
            cols[1],
            bastion_core::groups::Class::Tunnel,
            "WireGuard",
        ) {
            return;
        }
        f.render_widget(Paragraph::new(vec![
            Line::raw(""), Line::from(Span::styled("  No WireGuard tunnels yet. Press n to create one.", bold(text()))),
            Line::from(Span::styled("  Bastion generates keys, hands out addresses, and makes a ready-to-scan QR code for each phone or laptop.", dim())),
        ]).block(panel("WireGuard", true)), cols[1]);
        return;
    };
    let ifc = &ifs[i];
    let right = Layout::vertical([Constraint::Length(7), Constraint::Min(4)]).split(cols[1]);
    let up = ifc.is_up();
    let l = vec![
        Line::from(vec![
            Span::raw(" "),
            if up {
                pill("● up", good())
            } else {
                pill("○ down", bad())
            },
            Span::styled(
                format!("   {}  ·  udp/{}", ifc.address, ifc.listen_port),
                Style::default().fg(text()),
            ),
        ]),
        Line::from(vec![
            Span::styled(" public key ", dim()),
            Span::styled(ifc.public_key(), Style::default().fg(accent())),
        ]),
        Line::from(vec![
            Span::styled(" endpoint   ", dim()),
            Span::raw(if ifc.public_endpoint.is_empty() {
                "(not set)".to_string()
            } else {
                ifc.public_endpoint.clone()
            }),
        ]),
        Line::from(vec![
            Span::styled(" clients    ", dim()),
            Span::raw(format!(
                "{} · DNS {}",
                if ifc.full_tunnel {
                    "full tunnel (all traffic)"
                } else {
                    "VPN subnet only"
                },
                ifc.client_dns
            )),
        ]),
        Line::from(Span::styled(
            " u up/down (needs root + wireguard-tools) · w write .conf",
            dim(),
        )),
    ];
    f.render_widget(
        Paragraph::new(l).block(panel(ifc.name.clone(), true)),
        right[0],
    );

    let stats = app.wg_stats.get(&ifc.name);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let head = Row::new(
        ["Peer", "Address", "Last handshake", "↓", "↑"].map(|h| Cell::from(h).style(dim())),
    );
    let body: Vec<Row> = ifc
        .peers
        .iter()
        .map(|p| {
            let st = stats.and_then(|s| s.iter().find(|x| x.public_key == p.public_key));
            let (hs, c) = match st {
                Some(s) if s.last_handshake > 0 => {
                    let age = now.saturating_sub(s.last_handshake);
                    (
                        format!("{} ago", dur(age)),
                        if age < 180 { good() } else { warn() },
                    )
                }
                Some(_) => ("never".into(), bad()),
                None => (
                    if up {
                        "n/a".into()
                    } else {
                        "tunnel down".into()
                    },
                    dim_c(),
                ),
            };
            Row::new(vec![
                Cell::from(p.name.clone()).style(bold(text())),
                Cell::from(p.allowed_ips.clone()).style(Style::default().fg(accent())),
                Cell::from(hs).style(Style::default().fg(c)),
                Cell::from(
                    st.map(|s| bastion_core::netinfo::human_bytes(s.rx))
                        .unwrap_or_default(),
                ),
                Cell::from(
                    st.map(|s| bastion_core::netinfo::human_bytes(s.tx))
                        .unwrap_or_default(),
                ),
            ])
        })
        .collect();
    f.render_stateful_widget(
        Table::new(
            body,
            [
                Constraint::Length(16),
                Constraint::Length(18),
                Constraint::Length(18),
                Constraint::Length(11),
                Constraint::Min(8),
            ],
        )
        .header(head)
        .row_highlight_style(selected())
        .block(panel(
            "Peers   c add client · Enter show config + QR · d remove · D delete tunnel",
            true,
        )),
        right[1],
        &mut app.sel_peer,
    );
}

pub fn key(app: &mut App, k: KeyEvent) {
    match k.code {
        KeyCode::Char('.') => {
            app.sel_tunnel = (app.sel_tunnel + 1).min(app.tunnels.len().saturating_sub(1));
            return;
        }
        KeyCode::Char(',') => {
            app.sel_tunnel = app.sel_tunnel.saturating_sub(1);
            return;
        }
        KeyCode::Char('x') => {
            if let Some(t) = app.tunnels.get(app.sel_tunnel) {
                app.modal = Modal::Text {
                    title: format!(
                        "{} · {}",
                        t.vendor,
                        if t.iface.is_empty() {
                            "userspace"
                        } else {
                            &t.iface
                        }
                    ),
                    lines: bastion_core::tunnels::status_text(t)
                        .lines()
                        .map(String::from)
                        .collect(),
                    scroll: 0,
                };
            }
            return;
        }
        KeyCode::Char(']') => {
            let step = KeyEvent::from(KeyCode::Down);
            groups::nav_shown(app, bastion_core::groups::Class::Tunnel, step);
            app.sel_peer.select(Some(0));
            return;
        }
        KeyCode::Char('[') => {
            let step = KeyEvent::from(KeyCode::Up);
            groups::nav_shown(app, bastion_core::groups::Class::Tunnel, step);
            app.sel_peer.select(Some(0));
            return;
        }
        KeyCode::Char('n') => {
            let taken: Vec<_> = app
                .cfg
                .wireguard
                .interfaces
                .iter()
                .map(|i| i.name.clone())
                .collect();
            let name = (0..)
                .map(|n| format!("wg{n}"))
                .find(|n| !taken.contains(n))
                .unwrap();
            let n = taken.len() as u8;
            app.modal = Modal::Form(
                FormId::WgIface,
                Form::new(
                    "New WireGuard tunnel",
                    vec![
                        Field::text("Name", name, "interface name, e.g. wg0"),
                        Field::text(
                            "Address",
                            format!("10.{}.0.1/24", 8 + n),
                            "this server's address inside the VPN",
                        ),
                        Field::text(
                            "Port",
                            (51820 + n as u16).to_string(),
                            "UDP port to listen on (forward it on your router)",
                        ),
                        Field::text(
                            "Endpoint",
                            "",
                            "public host:port clients dial, e.g. vpn.example.org:51820",
                        ),
                        Field::text(
                            "Client DNS",
                            "1.1.1.1",
                            "DNS handed to clients (a resolver, or this server's VPN address)",
                        ),
                        Field::toggle(
                            "Full tunnel",
                            true,
                            "send ALL client traffic through the VPN",
                        ),
                    ],
                ),
            );
            return;
        }
        _ => {}
    }
    let Some(i) = cur(app) else { return };
    let np = app.cfg.wireguard.interfaces[i].peers.len();
    if nav(&mut app.sel_peer, np, k) {
        return;
    }
    let peer = app.sel_peer.selected().filter(|p| *p < np);
    match k.code {
        KeyCode::Char('c') => {
            app.modal = Modal::Form(
                FormId::WgClient(i),
                Form::new(
                    "Add client",
                    vec![Field::text(
                        "Name",
                        "",
                        "who or what is this, e.g. alice-phone",
                    )],
                ),
            )
        }
        KeyCode::Enter => {
            if let Some(p) = peer {
                show_client(app, i, p)
            }
        }
        KeyCode::Char('d') => {
            if let Some(p) = peer {
                app.modal = Modal::Confirm(
                    format!(
                        "Remove peer '{}'?",
                        app.cfg.wireguard.interfaces[i].peers[p].name
                    ),
                    Action::DeletePeer(i, p),
                );
            }
        }
        KeyCode::Char('D') => {
            app.modal = Modal::Confirm(
                format!(
                    "Delete tunnel '{}' and all its peers?",
                    app.cfg.wireguard.interfaces[i].name
                ),
                Action::DeleteIface(i),
            )
        }
        KeyCode::Char('w') => rewrite(app, i),
        KeyCode::Char('u') => {
            let ifc = app.cfg.wireguard.interfaces[i].clone();
            let conf = match ifc.write_conf(&app.home) {
                Ok(c) => c,
                Err(e) => {
                    app.say(format!("{e:#}"), false);
                    return;
                }
            };
            let action = if ifc.is_up() { "down" } else { "up" };
            if bastion_core::selfupdate::uid() != 0 {
                return as_root(app, action, &ifc.name);
            }
            app.spawn(&format!("wg-quick {action} {}", ifc.name), move || {
                wg::wg_quick(action, &conf).map(|_| format!("{} is {action}", ifc.name))
            });
        }
        _ => {}
    }
}

fn show_client(app: &mut App, i: usize, p: usize) {
    let ifc = &app.cfg.wireguard.interfaces[i];
    match ifc.client_config(p) {
        Ok(conf) => {
            let mut lines = vec![
                format!(
                    "  {} · scan with the WireGuard app, or copy the config below",
                    ifc.peers[p].name
                ),
                String::new(),
            ];
            match wg::qr_text(&conf) {
                Ok(q) => lines.extend(q.into_iter().map(|l| format!("  {l}"))),
                Err(e) => lines.push(format!("  (QR failed: {e})")),
            }
            lines.push(String::new());
            lines.extend(conf.lines().map(|l| format!("  {l}")));
            lines.push(String::new());
            lines.push("  Esc to close · ↑/↓ scroll".into());
            app.modal = Modal::Text {
                title: format!("Client: {}", ifc.peers[p].name),
                lines,
                scroll: 0,
            };
        }
        Err(e) => app.say(format!("{e:#}"), false),
    }
}

pub fn submit_iface(app: &mut App, f: &mut Form) -> Result<()> {
    let name = f.get(0).to_string();
    need(
        !name.is_empty()
            && name.len() <= 15
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'),
        "name: letters/digits, max 15 chars",
    )?;
    need(
        !app.cfg.wireguard.interfaces.iter().any(|i| i.name == name),
        "that name already exists",
    )?;
    let port: u16 = f
        .get(2)
        .parse()
        .map_err(|_| anyhow::anyhow!("port must be a number"))?;
    let mut ifc = Interface::new(&name, f.get(1), port, f.get(3));
    ifc.next_free_ip()?; // validates the address/prefix
    ifc.client_dns = f.get(4).into();
    ifc.full_tunnel = f.yes(5);
    ifc.group = groups::default_group(app);
    app.cfg.wireguard.interfaces.push(ifc);
    app.sel_iface
        .select(Some(app.cfg.wireguard.interfaces.len() - 1));
    app.sel_peer.select(Some(0));
    rewrite(app, app.cfg.wireguard.interfaces.len() - 1);
    Ok(())
}

pub fn submit_client(app: &mut App, i: usize, f: &mut Form) -> Result<()> {
    need(!f.get(0).is_empty(), "give the client a name")?;
    let ifc = &mut app.cfg.wireguard.interfaces[i];
    ifc.add_client(f.get(0))?;
    let p = ifc.peers.len() - 1;
    app.sel_peer.select(Some(p));
    rewrite(app, i);
    show_client(app, i, p);
    Ok(())
}

/// Persist, regenerate the server .conf, and hot-apply it if the tunnel is up.
pub fn rewrite(app: &mut App, i: usize) {
    app.save();
    let Some(ifc) = app.cfg.wireguard.interfaces.get(i) else {
        return;
    };
    match ifc.write_conf(&app.home) {
        Ok(conf) => {
            if ifc.is_up() && bastion_core::selfupdate::uid() != 0 {
                let name = ifc.name.clone();
                as_root(app, "sync", &name)
            } else if ifc.is_up() {
                match wg::reload(&ifc.name, &conf) {
                    Ok(()) => app.say("saved · applied to the running tunnel", true),
                    Err(e) => app.say(format!("saved, but live reload failed: {e:#}"), false),
                }
            } else {
                app.say(
                    format!(
                        "saved · {} written · press u to bring it up",
                        conf.display()
                    ),
                    true,
                )
            }
        }
        Err(e) => app.say(format!("{e:#}"), false),
    }
}

/// Tunnels belong to the kernel, so switching one takes root: ask for the sudo password.
fn as_root(app: &mut App, action: &str, name: &str) {
    use bastion_core::selfupdate::{Access, Priv, sudo_state};
    match sudo_state() {
        Access::Direct | Access::Passwordless => run(app, action, name, Priv::NoPrompt),
        Access::NeedsPassword => {
            app.modal = Modal::Form(
                FormId::SudoTunnel(action.into(), name.into()),
                Form::new(
                    "sudo password",
                    vec![Field::secret(
                        "Password",
                        if action == "sync" {
                            "to change the running tunnel too. Used once, never saved"
                        } else {
                            "to switch the tunnel on or off. Used once for sudo, never saved"
                        },
                    )],
                ),
            );
        }
        Access::NoSudo => app.say(
            "switching a tunnel needs root, and sudo is not available",
            false,
        ),
    }
}

fn run(app: &mut App, action: &str, name: &str, how: bastion_core::selfupdate::Priv) {
    let Some(i) = app.cfg.wireguard.interfaces.iter().find(|i| i.name == name) else {
        return app.say("that tunnel is gone", false);
    };
    let (conf, a, n) = (i.render_server(), action.to_string(), name.to_string());
    app.spawn(&format!("tunnel {name}: {action}"), move || {
        wg::tunnel(&a, &n, &conf, how)
    });
}

pub fn submit_sudo(app: &mut App, action: &str, name: &str, f: &mut Form) -> Result<()> {
    let how = crate::account::password(app, f, 0)?;
    run(app, action, name, how);
    Ok(())
}
