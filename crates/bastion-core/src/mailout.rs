//! Mail with the outside world, on top of the Mail & Cloud server: its public ports, its
//! certificate, the DNS records other mail servers look for, and what is stuck in the queue.
//!
//! Mail is sent directly to the receiving servers, without a relay.

use crate::{
    config::Config,
    ddns::now,
    dnsprov::Provider,
    paths::Home,
    records::{self, Rec},
    service::{Service, Status},
    stalwart::StalwartConfig,
};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    io::Read,
    net::{TcpStream, ToSocketAddrs},
    time::Duration,
};

/// Ports Row for the address where Thunderbird and others look up the settings.
pub const SETUP_ROW: &str = "mail-setup";

/// The three doors: other servers, sending apps, reading apps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MailPorts {
    pub smtp: u16,
    pub submissions: u16,
    pub imaps: u16,
}

impl Default for MailPorts {
    fn default() -> Self {
        Self {
            smtp: 25,
            submissions: 465,
            imaps: 993,
        }
    }
}

impl MailPorts {
    pub fn all(self) -> [u16; 3] {
        [self.smtp, self.submissions, self.imaps]
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Line {
    pub ok: bool,
    pub text: String,
}

/// What was last done and seen, in `stalwart/mail.json`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// what the server's ports and certificate were set up from
    applied: String,
    /// unix seconds of the last look at the DNS records
    pub dns_at: u64,
    pub dns: Vec<Line>,
    /// unix seconds since when the provider does not answer; 0 = it does
    dns_silent: u64,
    /// records we added: type, name, value
    added: Vec<(String, String, String)>,
    /// can this connection reach other mail servers? Empty = not tested, "ok", or why not
    pub outbound: String,
}

fn path(h: &Home) -> std::path::PathBuf {
    h.root.join("stalwart").join("mail.json")
}

pub fn load_state(h: &Home) -> State {
    std::fs::read_to_string(path(h))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_state(h: &Home, s: &State) -> Result<()> {
    crate::paths::write_private(&path(h), &serde_json::to_string_pretty(s)?)
}

/// The dashboard and the background process take turns: together they would add records twice, and
/// two SPF records count as none.
fn turn(h: &Home) -> Result<std::fs::File> {
    let f = std::fs::File::create(h.run_dir().join("mail.lock"))?;
    f.lock()?;
    Ok(f)
}

/// The server's database was replaced (a restore): look at everything anew.
pub fn forget(h: &Home) {
    if let Ok(_turn) = turn(h) {
        let mut st = load_state(h);
        st.applied.clear();
        st.dns_at = 0;
        let _ = save_state(h, &st);
    }
}

/// The name in the MX record. It must have an address of its own; with dynv6 only the zone itself
/// has one, and `cloud.zone` is an alias, which MX records must not point to.
pub fn mx_host(cfg: &Config) -> String {
    let host = &cfg.stalwart.hostname;
    cfg.ddns
        .entries
        .iter()
        .filter(|e| e.enabled && (*host == e.host || host.ends_with(&format!(".{}", e.host))))
        .map(|e| e.host.clone())
        .max_by_key(String::len)
        .unwrap_or_else(|| host.clone())
}

// ------------------------------------------------------------ the server

/// Bring Stalwart's ports and certificate in line. Restarts it when the ports changed.
/// Does nothing when that is settled already.
pub fn sync(h: &Home, cfg: &Config) -> Result<()> {
    let c = &cfg.stalwart;
    if !c.ready() || !matches!(Service::Stalwart.status(h), Status::Running(_)) {
        return Ok(());
    }
    let _turn = turn(h)?;
    let mut st = load_state(h);
    let cert = crate::acme::best(h, cfg, &c.hostname);
    let stamp = |p: &std::path::Path| {
        std::fs::metadata(p)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs())
    };
    let want = if c.mail {
        format!(
            "{:?}|{}|{}",
            c.mail_ports,
            mx_host(cfg),
            cert.map_or(String::new(), |e| {
                let p = e.cert_path(h);
                format!("{}@{}", p.display(), stamp(&p))
            })
        )
    } else {
        String::new()
    };
    if want == st.applied {
        return Ok(());
    }
    c.wait()?;
    let ports_changed = listeners(c)?;
    if c.mail {
        c.api(json!([["x:SystemSettings/set", {"update": {"singleton": {
            "mailExchangers": {"0": {"hostname": mx_host(cfg), "priority": 10}},
        }}}, "0"]]))?;
        if let Some(e) = cert {
            certificate(
                c,
                &e.cert_path(h).to_string_lossy(),
                &e.key_path(h).to_string_lossy(),
            )?;
        }
    }
    if ports_changed {
        Service::Stalwart.stop(h)?;
        Service::Stalwart.start(h, cfg)?;
        c.wait()?;
    } else {
        c.api(json!([
            ["x:Action/set", {"create": {"r": {"@type": "ReloadSettings"}}}, "0"],
            ["x:Action/set", {"create": {"t": {"@type": "ReloadTlsCertificates"}}}, "1"],
        ]))?;
    }
    st.applied = want;
    if !c.mail {
        st.outbound.clear();
    }
    save_state(h, &st)
}

/// Create, change or remove the mail listeners. `true` = something changed.
fn listeners(c: &StalwartConfig) -> Result<bool> {
    let r = c.api(json!([["x:NetworkListener/get", {"ids": null}, "0"]]))?;
    let have = r[0]["list"].as_array().cloned().unwrap_or_default();
    // [::] takes IPv4 too
    let any = if std::path::Path::new("/proc/net/if_inet6").exists() {
        "[::]"
    } else {
        "0.0.0.0"
    };
    let p = c.mail_ports;
    let (mut create, mut destroy) = (serde_json::Map::new(), vec![]);
    for (name, port, proto, implicit) in [
        ("smtp", p.smtp, "smtp", false),
        ("submissions", p.submissions, "smtp", true),
        ("imaps", p.imaps, "imap", true),
    ] {
        let bind = format!("{any}:{port}");
        let old = have.iter().find(|l| l["name"] == name);
        if let Some(l) = old {
            if c.mail && l["bind"].get(&bind).is_some() {
                continue;
            }
            destroy.extend(l["id"].as_str().map(String::from));
        }
        if c.mail {
            create.insert(
                name.into(),
                json!({"name": name, "bind": {bind: true}, "protocol": proto, "useTls": true, "implicitTls": implicit}),
            );
        }
    }
    if create.is_empty() && destroy.is_empty() {
        return Ok(false);
    }
    // first away with the old ones: names are unique
    if !destroy.is_empty() {
        c.api(json!([["x:NetworkListener/set", {"destroy": destroy}, "0"]]))?;
    }
    if !create.is_empty() {
        c.api(json!([["x:NetworkListener/set", {"create": create}, "0"]]))?;
    }
    Ok(true)
}

/// Let Stalwart read the certificate Bastion keeps renewed.
fn certificate(c: &StalwartConfig, cert: &str, key: &str) -> Result<()> {
    let r = c.api(json!([["x:Certificate/get", {"ids": null}, "0"]]))?;
    let mut there = false;
    let mut old = vec![];
    for x in r[0]["list"].as_array().into_iter().flatten() {
        if x["certificate"]["filePath"] == cert {
            there = true;
        } else if x["certificate"]["@type"] == "File" {
            old.extend(x["id"].as_str().map(String::from));
        }
    }
    if !there {
        c.api(json!([["x:Certificate/set", {"create": {"c": {
            "certificate": {"@type": "File", "filePath": cert},
            "privateKey": {"@type": "File", "filePath": key},
        }}}, "0"]]))?;
    }
    if !old.is_empty() {
        c.api(json!([["x:Certificate/set", {"destroy": old}, "0"]]))?;
    }
    Ok(())
}

// ------------------------------------------------------------- DNS

/// The records out of Stalwart's zone file that matter for mail, relative to `zone`.
///
/// Left out: MTA-STS and other records that promise things we do not serve, CAA (it would stop
/// Bastion's own certificates), and anything at `host`, which is an alias at dynv6.
pub fn wanted_records(zone_file: &str, zone: &str, host: &str) -> Vec<Rec> {
    let mut out = vec![];
    // a long value is spread over several lines in parentheses
    let mut lines: Vec<String> = vec![];
    let mut open = false;
    for l in zone_file.lines() {
        match lines.last_mut() {
            Some(last) if open => last.push_str(&format!(" {}", l.trim())),
            _ => lines.push(l.trim().to_string()),
        }
        let quoted = |s: &str| {
            let mut q = false;
            s.chars()
                .filter(|c| {
                    if *c == '"' {
                        q = !q;
                    }
                    !q && (*c == '(' || *c == ')')
                })
                .last()
        };
        open = match quoted(l) {
            Some('(') => true,
            Some(_) => false,
            None => open,
        };
    }
    for l in lines {
        let mut f = l.splitn(4, char::is_whitespace);
        let (Some(name), Some("IN"), Some(typ), Some(data)) =
            (f.next(), f.next(), f.next(), f.next())
        else {
            continue;
        };
        let name = name.trim_end_matches('.');
        let rel = if name.eq_ignore_ascii_case(zone) {
            String::new()
        } else if let Some(r) = name.strip_suffix(&format!(".{zone}")) {
            r.to_string()
        } else {
            continue;
        };
        if name.eq_ignore_ascii_case(host) && !rel.is_empty() {
            continue;
        }
        let mut rec = Rec {
            typ: typ.into(),
            name: rel,
            ..Default::default()
        };
        match typ {
            "TXT" => {
                // the quoted pieces belong together
                rec.data = data.split('"').skip(1).step_by(2).collect();
                let d = &rec.data;
                if d.starts_with("v=DMARC1") {
                    // reports would go to an account that does not exist
                    rec.data = d
                        .split(';')
                        .map(str::trim)
                        .filter(|p| !p.is_empty() && !p.starts_with("rua="))
                        .collect::<Vec<_>>()
                        .join("; ");
                } else if !d.starts_with("v=spf1") && !d.starts_with("v=DKIM1") {
                    continue;
                }
            }
            "MX" => {
                let Some((p, t)) = data.split_once(' ') else {
                    continue;
                };
                rec.priority = p.parse().ok();
                rec.data = t.trim().into();
            }
            "SRV" => {
                let v: Vec<&str> = data.split_whitespace().collect();
                let [p, w, port, t] = v[..] else { continue };
                if rec.name.starts_with("_pop3") {
                    continue;
                }
                (rec.priority, rec.weight, rec.port) =
                    (p.parse().ok(), w.parse().ok(), port.parse().ok());
                rec.data = t.into();
            }
            _ => continue,
        }
        out.push(rec);
    }
    out
}

fn plain(s: &str) -> String {
    s.replace("\" \"", "")
        .replace('"', "")
        .trim()
        .trim_end_matches('.')
        .to_lowercase()
}

/// What to do about one wanted record, given what the zone has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    There,
    Add,
    /// something else is in its place; ours would contradict it
    Conflict(String),
}

pub fn step(want: &Rec, have: &[Rec]) -> Step {
    let same_place = |r: &&Rec| {
        r.typ == want.typ
            && r.name.trim_start_matches('@').eq_ignore_ascii_case(&want.name)
            // a name may hold many TXT records, but only one SPF and one DMARC policy
            && (want.typ != "TXT"
                || plain(&r.data).split([' ', ';']).next() == plain(&want.data).split([' ', ';']).next())
    };
    let here: Vec<&Rec> = have.iter().filter(same_place).collect();
    if here.iter().any(|r| plain(&r.data) == plain(&want.data)) {
        return Step::There;
    }
    match here.first() {
        None => Step::Add,
        // somebody's own DMARC policy or service entry is as good as ours
        Some(_) if want.typ == "SRV" || plain(&want.data).starts_with("v=dmarc1") => Step::There,
        Some(r) => Step::Conflict(r.data.clone()),
    }
}

fn title(r: &Rec) -> String {
    let what = match r.typ.as_str() {
        "MX" => "MX (where mail for you goes)",
        "TXT" if r.data.starts_with("v=spf1") => "SPF (who may send for you)",
        "TXT" if r.data.starts_with("v=DKIM1") => "DKIM (signature key)",
        "TXT" => "DMARC (what to do with forgeries)",
        _ => return format!("{} {}", r.typ, r.name),
    };
    what.to_string()
}

fn zone_file(c: &StalwartConfig) -> Result<String> {
    let r = c.api(
        json!([["x:Domain/get", {"ids": null, "properties": ["name", "dnsZoneFile"]}, "0"]]),
    )?;
    r[0]["list"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|d| d["name"] == c.domain.as_str())
        .and_then(|d| d["dnsZoneFile"].as_str())
        .map(String::from)
        .with_context(|| format!("Stalwart has no domain {}", c.domain))
}

/// The dynv6 account and zone the mail domain is in.
fn zone_of(cfg: &Config) -> Result<Option<(Provider, records::Zone)>> {
    let domain = &cfg.stalwart.domain;
    for a in cfg
        .dns_accounts
        .iter()
        .filter(|a| records::supported(&a.kind))
    {
        let z = records::zones(&a.kind)?
            .into_iter()
            .filter(|z| *domain == z.name || domain.ends_with(&format!(".{}", z.name)))
            .max_by_key(|z| z.name.len());
        if let Some(z) = z {
            return Ok(Some((a.kind.clone(), z)));
        }
    }
    Ok(None)
}

/// Seconds between two looks at the records.
const LOOK: u64 = 900;

/// How long the provider may be silent before it is a problem.
const SILENT: u64 = 3 * 3600;
const UNCHECKED: &str = "the DNS records could not be checked";

/// Make sure the records are at the DNS provider. What exists is never changed.
pub fn publish(h: &Home, cfg: &Config) -> Result<Vec<Line>> {
    let c = &cfg.stalwart;
    let _turn = turn(h)?;
    let mut st = load_state(h);
    let mut lines = vec![];
    let made = (|| -> Result<()> {
        let text = zone_file(c)?;
        let Some((p, z)) = zone_of(cfg)? else {
            lines.push(Line {
                ok: false,
                text: format!("{} is not in a dynv6 account connected here, so its records must be added by hand: the list is under v", c.domain),
            });
            return Ok(());
        };
        let mut have = records::records(&p, z.id)?;
        // an earlier double of one of ours
        for i in (1..have.len()).rev() {
            let same = |a: &Rec| {
                (&a.typ, &a.name, &a.data) == (&have[i].typ, &have[i].name, &have[i].data)
            };
            let ours = st.added.iter().any(|(t, n, d)| {
                *t == have[i].typ && *n == have[i].name && plain(d) == plain(&have[i].data)
            });
            if ours && have[..i].iter().any(same) {
                records::delete(&p, z.id, have[i].id)?;
                have.remove(i);
            }
        }
        for r in wanted_records(&text, &z.name, &c.hostname) {
            let t = title(&r);
            let (ok, text) = match step(&r, &have) {
                Step::There => (true, t),
                Step::Add => match records::add(&p, z.id, &r) {
                    Ok(_) => {
                        st.added.push((r.typ, r.name, r.data));
                        (true, format!("{t}: added"))
                    }
                    Err(e) => (false, format!("{t}: {e:#}")),
                },
                Step::Conflict(other) => (
                    false,
                    format!(
                        "{t}: the zone already says '{other}'. Remove that on the Zones tab if mail should come here"
                    ),
                ),
            };
            lines.push(Line { ok, text });
        }
        Ok(())
    })();
    settle(&mut st, made, lines, now());
    save_state(h, &st)?;
    Ok(st.dns)
}

/// Keep what a look at the records found. A provider that does not answer for once says nothing about
/// the records: what was known still holds, and nobody hears of it until it lasts.
fn settle(st: &mut State, made: Result<()>, mut lines: Vec<Line>, now: u64) {
    st.dns_at = now;
    match made {
        Ok(()) => st.dns_silent = 0,
        Err(e) => {
            if crate::http::passing(&e) {
                if st.dns_silent == 0 {
                    st.dns_silent = now;
                }
                if now.saturating_sub(st.dns_silent) < SILENT {
                    st.dns.retain(|l| !l.text.starts_with(UNCHECKED));
                    // again in five minutes
                    st.dns_at = now.saturating_sub(LOOK - 300);
                    return;
                }
            }
            lines.push(Line {
                ok: false,
                text: format!("{UNCHECKED}: {e:#}"),
            });
        }
    }
    st.dns = lines;
}

/// Take back the records we added, so that nobody sends mail to closed doors.
fn unpublish(h: &Home, cfg: &Config) -> Result<usize> {
    let _turn = turn(h)?;
    let mut st = load_state(h);
    if st.added.is_empty() {
        return Ok(0);
    }
    let Some((p, z)) = zone_of(cfg)? else {
        return Ok(0);
    };
    let mut n = 0;
    for r in records::records(&p, z.id)? {
        let ours = st
            .added
            .iter()
            .any(|(t, name, d)| *t == r.typ && *name == r.name && plain(d) == plain(&r.data));
        if ours {
            records::delete(&p, z.id, r.id)?;
            n += 1;
        }
    }
    st.added.clear();
    st.dns.clear();
    save_state(h, &st)?;
    Ok(n)
}

/// Regular care, from the background process.
pub fn tick(h: &Home, cfg: &Config) -> Result<()> {
    sync(h, cfg)?;
    if cfg.stalwart.mail
        && matches!(Service::Stalwart.status(h), Status::Running(_))
        && now().saturating_sub(load_state(h).dns_at) >= LOOK
    {
        // keys are replaced every few months, and dynv6 has been seen losing records
        publish(h, cfg)?;
    }
    Ok(())
}

// ---------------------------------------------------------- checks

/// Can we talk to another mail server at all? Many home connections block port 25.
/// Opens a connection to Google's mail server and reads its greeting; sends nothing.
fn outbound() -> Result<()> {
    let to = std::env::var("BASTION_MX_TEST").unwrap_or("gmail-smtp-in.l.google.com:25".into());
    let addr = to
        .to_socket_addrs()?
        .find(|a| a.is_ipv4())
        .context("no address")?;
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(8))?;
    s.set_read_timeout(Some(Duration::from_secs(8)))?;
    let mut b = [0u8; 3];
    s.read_exact(&mut b)?;
    if &b != b"220" {
        bail!("unexpected greeting");
    }
    Ok(())
}

/// A message that is still waiting to be delivered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Waiting {
    pub from: String,
    pub to: String,
    pub why: String,
}

/// Why a message is still here, from its recipient's status.
pub fn why(st: &Value) -> String {
    let t = |k: &str| st[k].as_str().filter(|s| !s.is_empty()).map(String::from);
    let text = match st["@type"].as_str() {
        Some("TemporaryFailure" | "PermanentFailure") => {
            let server = t("responseHostname").map_or(String::new(), |h| format!("{h} said: "));
            let code = st["responseCode"]
                .as_u64()
                .map_or(String::new(), |c| format!("{c} "));
            let what = t("responseMessage")
                .or(t("errorMessage"))
                .or(t("errorType"))
                .unwrap_or_else(|| "it failed, without a reason".into());
            format!("{server}{code}{what}")
        }
        _ => "waiting for its next try".into(),
    };
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn waiting(c: &StalwartConfig) -> Result<Vec<Waiting>> {
    let r = c.api(json!([["x:QueuedMessage/get", {"ids": null}, "0"]]))?;
    let mut out = vec![];
    for m in r[0]["list"].as_array().into_iter().flatten() {
        for (to, st) in m["recipients"].as_object().into_iter().flatten() {
            out.push(Waiting {
                from: m["returnPath"].as_str().unwrap_or("").into(),
                to: to.clone(),
                why: why(&st["status"]),
            });
        }
    }
    Ok(out)
}

/// Everything about mail in one report.
pub fn report(h: &Home, cfg: &Config) -> Vec<String> {
    let c = &cfg.stalwart;
    let st = load_state(h);
    let mark = |ok: bool| if ok { "✓" } else { "✗" };
    let mut v = vec!["Ports on this machine".to_string()];
    for (p, what) in c.mail_ports.all().into_iter().zip([
        "mail from other servers",
        "sending from your apps",
        "reading in your apps",
    ]) {
        let ok = crate::check::answers(&format!("127.0.0.1:{p}"));
        let why = if ok {
            String::new()
        } else {
            crate::ports::port_problem(p, false).map_or(" is closed".into(), |m| format!(": {m}"))
        };
        v.push(format!("  {} {p:<5} {what}{why}", mark(ok)));
    }
    let router = crate::router::load_state(h);
    if router.found {
        for p in c.mail_ports.all() {
            let r = router.rows.iter().find(|r| r.key == format!("{p}/tcp"));
            if let Some(r) = r {
                v.push(format!("  {} {p:<5} on the router: {}", mark(r.ok), r.text));
            }
        }
    }
    v.push(String::new());
    v.push("Certificate".into());
    v.push(match crate::acme::best(h, cfg, &c.hostname) {
        Some(e) => format!("  ✓ '{}' covers {}", e.name, c.hostname),
        None => format!(
            "  ✗ none for {} yet: apps will complain about the security",
            c.hostname
        ),
    });
    v.push(String::new());
    v.push("DNS records".into());
    v.extend(
        st.dns
            .iter()
            .map(|l| format!("  {} {}", mark(l.ok), l.text)),
    );
    if st.dns_silent != 0 && !st.dns.iter().any(|l| l.text.starts_with(UNCHECKED)) {
        v.push(
            "  (your DNS provider did not answer just now; Bastion asks again in five minutes)"
                .into(),
        );
    }
    v.push(String::new());
    v.push("Sending (directly, without a relay)".into());
    v.push(match st.outbound.as_str() {
        "" => "  – not tested yet (t)".into(),
        "ok" => "  ✓ other mail servers can be reached (port 25 is not blocked)".into(),
        e => format!("  ✗ other mail servers cannot be reached: {e}. Your internet provider probably blocks port 25; then mail can only be sent through a relay"),
    });
    v.push("  Big providers distrust mail that comes straight from a home connection: expect it in the".into());
    v.push(
        "  spam folder, or refused. A refusal arrives in the sender's inbox and says why.".into(),
    );
    v
}

/// The records as text, to copy by hand.
pub fn records_text(cfg: &Config) -> Result<Vec<String>> {
    let c = &cfg.stalwart;
    Ok(wanted_records(&zone_file(c)?, &c.domain, &c.hostname)
        .into_iter()
        .map(|r| {
            let n = [r.priority, r.weight, r.port]
                .into_iter()
                .flatten()
                .map(|n| format!("{n} "))
                .collect::<String>();
            let name = if r.name.is_empty() { "@" } else { &r.name };
            format!("{:<4} {name}   {n}{}", r.typ, r.data)
        })
        .collect())
}

/// The slow half of switching mail on or off; `cfg.stalwart.mail` says which. Returns the report.
pub fn switch(h: &Home, cfg: &Config) -> Result<Vec<String>> {
    if !cfg.stalwart.mail {
        let gone = unpublish(h, cfg);
        sync(h, cfg)?;
        return Ok(vec![
            "Mail with the outside world is off, its ports are closed.".into(),
            match gone {
                Ok(n) => format!("{n} DNS records were removed."),
                Err(e) => format!("Its DNS records are still there: {e:#}"),
            },
        ]);
    }
    sync(h, cfg)?;
    publish(h, cfg)?;
    test(h)?;
    Ok(report(h, cfg))
}

/// Test the way out and remember the result.
pub fn test(h: &Home) -> Result<()> {
    let r = outbound();
    let _turn = turn(h)?;
    let mut st = load_state(h);
    st.outbound = r.map_or_else(|e| format!("{e:#}"), |_| "ok".into());
    save_state(h, &st)
}

/// The row that lets Thunderbird find the settings from the address alone.
pub fn sync_rows(cfg: &mut Config) {
    let c = cfg.stalwart.clone();
    cfg.ports.retain(|e| e.name != SETUP_ROW);
    if c.mail {
        cfg.ports.push(crate::ports::Expose {
            name: SETUP_ROW.into(),
            kind: crate::ports::Kind::Web,
            public_port: 0,
            target: format!("127.0.0.1:{}", c.port),
            hostname: format!("autoconfig.{}", c.domain),
            enabled: true,
            auto: true,
            until: 0,
            site: Default::default(),
            group: String::new(),
        });
    }
}

/// Problems for the health screen, from what was last seen.
pub fn problems(h: &Home, cfg: &Config) -> Vec<String> {
    let c = &cfg.stalwart;
    if !c.mail || !matches!(Service::Stalwart.status(h), Status::Running(_)) {
        return vec![];
    }
    let st = load_state(h);
    let mut v = vec![];
    for p in c.mail_ports.all() {
        if !st.applied.is_empty() && !crate::check::answers(&format!("127.0.0.1:{p}")) {
            v.push(crate::ports::port_problem(p, false).map_or(
                format!("mail: port {p} is closed; its log may say why"),
                |m| format!("mail: {m}"),
            ));
        }
    }
    v.extend(
        st.dns
            .iter()
            .filter(|l| !l.ok)
            .map(|l| format!("mail: {}", l.text)),
    );
    if !matches!(st.outbound.as_str(), "" | "ok") {
        v.push("mail: port 25 to other servers seems blocked by your internet provider, so mail cannot be sent directly".into());
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_silent_provider_is_no_problem_until_it_lasts() {
        let slow = || Err(anyhow::anyhow!("curl: (28) Operation timed out"));
        let good = || {
            vec![Line {
                ok: true,
                text: "MX".into(),
            }]
        };
        let bad = |st: &State| st.dns.iter().filter(|l| !l.ok).count();
        let mut st = State::default();
        let t = 1_000_000;
        settle(&mut st, Ok(()), good(), t);
        settle(&mut st, slow(), vec![], t + LOOK);
        assert_eq!((st.dns.len(), bad(&st)), (1, 0));
        // asked again soon
        assert_eq!(t + LOOK + 300 - st.dns_at, LOOK);
        settle(&mut st, slow(), vec![], t + LOOK + SILENT);
        assert_eq!(bad(&st), 1);
        settle(&mut st, Ok(()), good(), t + 2 * SILENT);
        assert_eq!((st.dns_silent, bad(&st)), (0, 0));
        // a wrong token is told at once
        settle(
            &mut st,
            Err(anyhow::anyhow!("dynv6: the token is not valid")),
            vec![],
            t + 3 * SILENT,
        );
        assert_eq!(bad(&st), 1);
        // what an older Bastion wrote down goes away
        settle(&mut st, slow(), vec![], t + 4 * SILENT);
        assert_eq!(bad(&st), 0);
    }
}
