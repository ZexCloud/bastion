//! Zones tab: edit a DNS provider's zones and records (dynv6) from the dashboard.
use super::*;
use crate::form::Field;
use anyhow::Context as _;
use bastion_core::{
    dnsprov::Provider,
    records::{self, Rec, TYPES, Zone},
};
use ratatui::widgets::{Cell, Row, Table};

#[derive(Default)]
pub struct ZonesView {
    /// name of the DNS account in use
    pub acct: String,
    pub zones: Vec<Zone>,
    pub sel_zone: TableState,
    pub recs: Vec<Rec>,
    pub sel_rec: TableState,
    pub in_recs: bool,
    /// account the zone list belongs to / zone the record list belongs to
    pub loaded: Option<String>,
    pub rec_zone: Option<u64>,
    pub error: String,
}

fn supported(app: &App) -> Vec<String> {
    app.cfg
        .dns_accounts
        .iter()
        .filter(|a| records::supported(&a.kind))
        .map(|a| a.name.clone())
        .collect()
}

fn provider(app: &App) -> Option<Provider> {
    app.cfg
        .dns_accounts
        .iter()
        .find(|a| a.name == app.zv.acct)
        .map(|a| a.kind.clone())
}

fn cur_zone(app: &App) -> Option<&Zone> {
    app.zv.sel_zone.selected().and_then(|i| app.zv.zones.get(i))
}

fn cur_rec(app: &App) -> Option<usize> {
    app.zv.sel_rec.selected().filter(|i| *i < app.zv.recs.len())
}

/// Called from the app tick: fetch what the screen needs but does not have yet.
pub fn autoload(app: &mut App) {
    if app.busy.is_some() {
        return;
    }
    let ok = supported(app);
    if !ok.contains(&app.zv.acct) {
        app.zv.acct = ok.first().cloned().unwrap_or_default();
        app.zv.loaded = None;
    }
    let Some(p) = provider(app) else { return };
    if app.zv.loaded.as_deref() != Some(app.zv.acct.as_str()) {
        let acct = app.zv.acct.clone();
        app.zv.loaded = Some(acct.clone());
        app.zv.zones.clear();
        app.zv.recs.clear();
        app.zv.rec_zone = None;
        app.zv.error.clear();
        app.spawn_job("loading zones", move || Job::Zones {
            acct,
            res: records::zones(&p).map_err(|e| format!("{e:#}")),
            msg: None,
        });
        return;
    }
    if let Some(z) = cur_zone(app) {
        if app.zv.rec_zone != Some(z.id) {
            let (acct, id) = (app.zv.acct.clone(), z.id);
            app.zv.rec_zone = Some(id);
            app.spawn_job("loading records", move || Job::Recs {
                acct,
                zone: id,
                res: records::records(&p, id).map_err(|e| format!("{e:#}")),
                msg: None,
            });
        }
    }
}

/// Run a change at the provider, then re-read the records so the table shows the truth.
fn change_record(
    app: &mut App,
    msg: &'static str,
    f: impl FnOnce(&Provider, u64) -> anyhow::Result<()> + Send + 'static,
) -> Result<()> {
    need(app.busy.is_none(), "busy, try again in a moment")?;
    let (Some(p), Some(z)) = (provider(app), cur_zone(app).map(|z| z.id)) else {
        bail!("pick a zone first");
    };
    let acct = app.zv.acct.clone();
    app.spawn_job("talking to the DNS provider", move || {
        let res = f(&p, z)
            .and_then(|_| records::records(&p, z))
            .map_err(|e| format!("{e:#}"));
        Job::Recs {
            acct,
            zone: z,
            res,
            msg: Some(msg.into()),
        }
    });
    Ok(())
}

pub fn delete_record(app: &mut App, i: usize) {
    let Some(r) = app.zv.recs.get(i).map(|r| r.id) else {
        return;
    };
    if let Err(e) = change_record(app, "record deleted", move |p, z| records::delete(p, z, r)) {
        app.say(format!("{e:#}"), false);
    }
}

pub fn delete_zone(app: &mut App, i: usize) {
    let (Some(p), Some(z)) = (provider(app), app.zv.zones.get(i).map(|z| z.id)) else {
        return;
    };
    let acct = app.zv.acct.clone();
    app.zv.rec_zone = None;
    app.spawn_job("deleting the zone", move || Job::Zones {
        acct,
        res: records::delete_zone(&p, z)
            .and_then(|_| records::zones(&p))
            .map_err(|e| format!("{e:#}")),
        msg: Some("zone deleted".into()),
    });
}

pub fn draw(app: &mut App, f: &mut Frame, r: Rect) {
    let rows = Layout::vertical([Constraint::Length(4), Constraint::Min(6)]).split(r);
    let accts = supported(app);
    if accts.is_empty() {
        f.render_widget(
            Paragraph::new(vec![
                Line::raw(""),
                Line::from(Span::styled("  Edit your DNS records from here, once you have a dynv6 account.", bold(text()))),
                Line::from(Span::styled("  On the DDNS tab press A, choose provider dynv6 and paste an HTTP token (dynv6.com/keys).", dim())),
                Line::from(Span::styled("  Other providers: only dynv6 has a records editor so far.", dim())),
            ])
            .block(panel("Zones & records", true)),
            r,
        );
        return;
    }
    let zv = &app.zv;
    f.render_widget(
        Paragraph::new(vec![
            Line::from(vec![
                Span::styled(" account ", dim()),
                Span::styled(zv.acct.clone(), bold(accent())),
                Span::styled(
                    if accts.len() > 1 { "   [ ] switch account" } else { "" },
                    dim(),
                ),
                Span::styled(
                    "   r refresh   v prove to a site that a domain is yours (Fluxer, Discord...)",
                    dim(),
                ),
            ]),
            Line::from(Span::styled(
                if zv.error.is_empty() {
                    " Changes go straight to the provider. A/AAAA records at the zone itself are also what Dynamic DNS updates.".to_string()
                } else {
                    format!(" ✗ {}", zv.error)
                },
                if zv.error.is_empty() { dim() } else { Style::default().fg(bad()) },
            )),
        ])
        .block(panel("Zones & records · dynv6", true)),
        rows[0],
    );
    let cols = Layout::horizontal([Constraint::Length(34), Constraint::Min(30)]).split(rows[1]);

    let zbody: Vec<Row> = zv
        .zones
        .iter()
        .map(|z| {
            Row::new(vec![
                Cell::from(z.name.clone()).style(bold(text())),
                Cell::from(z.ipv4.clone()).style(dim()),
            ])
        })
        .collect();
    let zt = if zv.in_recs {
        "Zones"
    } else {
        "Zones   Enter open · n new · X delete"
    };
    if zbody.is_empty() {
        f.render_widget(
            Paragraph::new(Span::styled(
                if app.busy.is_some() {
                    " loading..."
                } else {
                    " no zones (n creates one)"
                },
                dim(),
            ))
            .block(panel(zt, !zv.in_recs)),
            cols[0],
        );
    } else {
        f.render_stateful_widget(
            Table::new(zbody, [Constraint::Min(16), Constraint::Length(15)])
                .row_highlight_style(selected())
                .block(panel(zt, !zv.in_recs)),
            cols[0],
            &mut app.zv.sel_zone,
        );
    }

    let zname = cur_zone(app).map(|z| z.name.clone()).unwrap_or_default();
    let head = Row::new(["Type", "Name", "Value", ""].map(|h| Cell::from(h).style(dim())));
    let rbody: Vec<Row> = app
        .zv
        .recs
        .iter()
        .map(|r| {
            let extra = match r.typ.as_str() {
                "MX" => format!("prio {}", r.priority.unwrap_or(0)),
                "SRV" => format!(
                    "prio {} w {} :{}",
                    r.priority.unwrap_or(0),
                    r.weight.unwrap_or(0),
                    r.port.unwrap_or(0)
                ),
                "CAA" => format!("{} {}", r.flags.unwrap_or(0), r.tag),
                _ => String::new(),
            };
            let value = if r.expanded.is_empty()
                || r.expanded.trim_end_matches('.') == r.data.trim_end_matches('.')
            {
                r.data.clone()
            } else {
                format!("{}  → {}", r.data, r.expanded)
            };
            Row::new(vec![
                Cell::from(r.typ.clone()).style(Style::default().fg(accent2())),
                Cell::from(if r.name.is_empty() {
                    "@".to_string()
                } else {
                    r.name.clone()
                })
                .style(bold(text())),
                Cell::from(value),
                Cell::from(extra).style(dim()),
            ])
        })
        .collect();
    let rt = format!(
        "Records of {}   {}",
        if zname.is_empty() { "-" } else { &zname },
        if app.zv.in_recs {
            "a add · e edit · d delete · Esc back"
        } else {
            "a add"
        }
    );
    if rbody.is_empty() {
        f.render_widget(
            Paragraph::new(Span::styled(
                if app.busy.is_some() {
                    " loading..."
                } else {
                    " no records (press a to add one)"
                },
                dim(),
            ))
            .block(panel(rt, app.zv.in_recs)),
            cols[1],
        );
    } else {
        f.render_stateful_widget(
            Table::new(
                rbody,
                [
                    Constraint::Length(6),
                    Constraint::Length(18),
                    Constraint::Min(20),
                    Constraint::Length(22),
                ],
            )
            .header(head)
            .row_highlight_style(selected())
            .block(panel(rt, app.zv.in_recs)),
            cols[1],
            &mut app.zv.sel_rec,
        );
    }
}

pub fn key(app: &mut App, k: KeyEvent) {
    if k.code == KeyCode::Char('v') {
        return open_proof(app);
    }
    let accts = supported(app);
    if accts.is_empty() {
        return;
    }
    let pos = accts.iter().position(|a| *a == app.zv.acct).unwrap_or(0);
    match k.code {
        KeyCode::Char(']') | KeyCode::Char('[') => {
            let n = accts.len();
            let np = if k.code == KeyCode::Char(']') {
                (pos + 1) % n
            } else {
                (pos + n - 1) % n
            };
            app.zv.acct = accts[np].clone();
            app.zv.loaded = None;
            return;
        }
        KeyCode::Char('r') => {
            app.zv.loaded = None;
            return;
        }
        KeyCode::Char('a') => return open_record(app, None),
        _ => {}
    }
    if app.zv.in_recs {
        let n = app.zv.recs.len();
        if nav(&mut app.zv.sel_rec, n, k) {
            return;
        }
        match k.code {
            KeyCode::Esc | KeyCode::Backspace => app.zv.in_recs = false,
            KeyCode::Char('e') | KeyCode::Enter => {
                if let Some(i) = cur_rec(app) {
                    open_record(app, Some(i));
                }
            }
            KeyCode::Char('d') => {
                if let Some(i) = cur_rec(app) {
                    let r = &app.zv.recs[i];
                    app.modal = Modal::Confirm(
                        format!(
                            "Delete {} {} → {} at the provider?",
                            r.typ,
                            if r.name.is_empty() { "@" } else { &r.name },
                            r.data
                        ),
                        Action::DeleteRemoteRec(i),
                    );
                }
            }
            _ => {}
        }
    } else {
        let n = app.zv.zones.len();
        if nav(&mut app.zv.sel_zone, n, k) {
            return;
        }
        match k.code {
            KeyCode::Enter => {
                if !app.zv.recs.is_empty() {
                    app.zv.in_recs = true;
                    app.zv.sel_rec.select(Some(0));
                }
            }
            KeyCode::Char('n') => {
                app.modal = Modal::Form(
                    FormId::RemoteZone,
                    Form::new(
                        "New zone",
                        vec![Field::text(
                            "Name",
                            "",
                            "e.g. myserver.dynv6.net (needs a token that is not limited to one zone)",
                        )],
                    ),
                );
            }
            KeyCode::Char('X') => {
                if let Some(i) = app.zv.sel_zone.selected().filter(|i| *i < n) {
                    app.modal = Modal::Confirm(
                        format!(
                            "Delete zone '{}' and ALL its records at the provider? This cannot be undone.",
                            app.zv.zones[i].name
                        ),
                        Action::DeleteRemoteZone(i),
                    );
                }
            }
            _ => {}
        }
    }
}

fn open_record(app: &mut App, idx: Option<usize>) {
    if cur_zone(app).is_none() {
        app.say("pick a zone first", false);
        return;
    }
    let r = idx.and_then(|i| app.zv.recs.get(i).cloned());
    let num = |v: Option<u32>| v.map(|x| x.to_string()).unwrap_or_default();
    let r = r.as_ref();
    app.modal = Modal::Form(
        FormId::RemoteRec(idx),
        Form::new(
            if idx.is_some() {
                "Edit record"
            } else {
                "New record"
            },
            vec![
                Field::choice(
                    "Type",
                    &TYPES,
                    r.map_or("A", |r| r.typ.as_str()),
                    "cannot be changed later: delete and add instead",
                ),
                Field::text(
                    "Name",
                    r.map(|r| {
                        if r.name.is_empty() {
                            "@".to_string()
                        } else {
                            r.name.clone()
                        }
                    })
                    .unwrap_or_default(),
                    "relative to the zone: www, mail, _sip._tcp · @ = the zone itself",
                ),
                Field::text(
                    "Value",
                    r.map(|r| r.data.clone()).unwrap_or_default(),
                    "A: IPv4 · AAAA: IPv6 · CNAME/MX/SRV: host name · TXT/SPF: text · CAA: the CA, e.g. letsencrypt.org",
                ),
                Field::text(
                    "Priority",
                    num(r.and_then(|r| r.priority)),
                    "MX and SRV (lower is preferred)",
                ),
                Field::text("Weight", num(r.and_then(|r| r.weight)), "SRV"),
                Field::text("Port", num(r.and_then(|r| r.port)), "SRV"),
                Field::text("Flags", num(r.and_then(|r| r.flags)), "CAA, normally 0"),
                Field::text(
                    "Tag",
                    r.map(|r| r.tag.clone()).unwrap_or_default(),
                    "CAA: issue, issuewild or iodef",
                ),
            ],
        ),
    );
}

pub fn submit_record(app: &mut App, idx: Option<usize>, f: &mut Form) -> Result<()> {
    let num = |i: usize, what: &str| -> Result<Option<u32>> {
        let v = f.get(i).trim();
        if v.is_empty() {
            return Ok(None);
        }
        v.parse()
            .map(Some)
            .map_err(|_| anyhow::anyhow!("{what} must be a whole number"))
    };
    let name = f.get(1).trim();
    let mut rec = Rec {
        typ: f.get(0).to_string(),
        name: if name == "@" {
            String::new()
        } else {
            name.to_string()
        },
        data: f.get(2).trim().to_string(),
        priority: num(3, "priority")?,
        weight: num(4, "weight")?,
        port: num(5, "port")?,
        flags: num(6, "flags")?,
        tag: f.get(7).trim().to_string(),
        ..Default::default()
    };
    rec.validate()?;
    match idx {
        Some(i) => {
            let old = app
                .zv
                .recs
                .get(i)
                .context("that record is gone, refresh with r")?;
            need(
                old.typ == rec.typ,
                "the type cannot be changed: delete the record and add a new one",
            )?;
            rec.id = old.id;
            change_record(app, "record saved", move |p, z| records::update(p, z, &rec))
        }
        None => change_record(app, "record added", move |p, z| {
            records::add(p, z, &rec).map(drop)
        }),
    }
}

pub fn submit_zone(app: &mut App, f: &mut Form) -> Result<()> {
    need(app.busy.is_none(), "busy, try again in a moment")?;
    let Some(p) = provider(app) else {
        bail!("no account")
    };
    let name = f.get(0).to_string();
    let acct = app.zv.acct.clone();
    app.zv.rec_zone = None;
    app.spawn_job("creating the zone", move || Job::Zones {
        acct,
        res: records::add_zone(&p, &name)
            .and_then(|_| records::zones(&p))
            .map_err(|e| format!("{e:#}")),
        msg: Some("zone created".into()),
    });
    Ok(())
}

/// The domain a bare `_fluxer` belongs to.
fn proof_domain(app: &App) -> String {
    cur_zone(app)
        .map(|z| z.name.clone())
        .or_else(|| {
            app.cfg
                .ddns
                .entries
                .iter()
                .find(|e| e.enabled)
                .map(|e| e.host.clone())
        })
        .unwrap_or_default()
}

fn open_proof(app: &mut App) {
    if app.cfg.dns_accounts.is_empty() {
        return app.say("connect your DNS first: Ports tab, D", false);
    }
    app.modal = Modal::Form(
        FormId::Proof,
        Form::new(
            "Prove that a domain is yours",
            vec![
                Field::text(
                    "Host",
                    "",
                    "copy it from the site, e.g. _fluxer.example.org or _discord",
                ),
                Field::text(
                    "Value",
                    "",
                    "copy it from the site, e.g. fluxer-verification=979b... or dh=...",
                ),
            ],
        ),
    );
}

pub fn submit_proof(app: &mut App, f: &mut Form) -> Result<()> {
    need(app.busy.is_none(), "busy, try again in a moment")?;
    // pasted into the wrong fields: only the value has a '='
    let (a, b) = (f.get(0).to_string(), f.get(1).to_string());
    let (a, b) = if a.contains('=') && !b.contains('=') {
        (b, a)
    } else {
        (a, b)
    };
    let host = bastion_core::proof::host(&a, &proof_domain(app))?;
    let value = bastion_core::proof::value(&b)?;
    let cfg = app.cfg.clone();
    // the list is out of date afterwards
    app.zv.rec_zone = None;
    app.spawn("adding the record", move || {
        let m = bastion_core::proof::add(&cfg, &host, &value)?;
        Ok(format!("{host}: {m}"))
    });
    Ok(())
}
