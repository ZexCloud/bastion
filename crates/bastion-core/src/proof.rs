//! Showing a site such as Fluxer, Discord, Mastodon's helpers or a search engine that a domain is
//! yours: they name a host and a text, and look for that text in a TXT record.

use crate::{
    config::Config,
    dnsprov::Provider,
    records::{self, Rec},
};
use anyhow::{Context, Result, bail};

/// The full name from what was pasted: `_fluxer.example.org`, `_fluxer`, `@`, or a whole address.
pub fn host(typed: &str, domain: &str) -> Result<String> {
    let t = typed.trim().trim_matches(['"', '`']).to_lowercase();
    let t = t
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_string();
    let domain = domain.trim_end_matches('.').to_lowercase();
    let full = if t.is_empty() || t == "@" {
        domain
    } else if t.contains('.') || domain.is_empty() {
        t
    } else {
        format!("{t}.{domain}")
    };
    let fine = full.contains('.')
        && !full.starts_with('.')
        && !full.contains("..")
        && full
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'));
    if !fine {
        bail!("the host looks like _fluxer.example.org");
    }
    Ok(full)
}

/// The text without the quotes some sites show around it.
pub fn value(typed: &str) -> Result<String> {
    let t = typed.trim();
    let t = t
        .strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .unwrap_or(t)
        .trim();
    if t.is_empty() {
        bail!("paste the value the site shows");
    }
    if t.contains(['\n', '\r', '"']) || t.len() > 1000 {
        bail!("that does not look like one value");
    }
    Ok(t.to_string())
}

/// Records at `name` that an earlier try for the same site left behind: same `key=`, other text.
/// Only at names made for this (`_something`); a domain itself may carry several on purpose.
pub fn outdated<'a>(have: &'a [Rec], name: &str, value: &str) -> Vec<&'a Rec> {
    let key = |v: &str| {
        v.split_once('=')
            .map(|(k, _)| k.trim_matches('"').to_string())
    };
    if !name.starts_with('_') {
        return vec![];
    }
    have.iter()
        .filter(|r| {
            r.typ == "TXT"
                && r.name.eq_ignore_ascii_case(name)
                && r.data.trim_matches('"') != value
                && key(value).is_some()
                && key(&r.data) == key(value)
        })
        .collect()
}

/// Put the text at the host. Returns what to tell the user.
pub fn add(cfg: &Config, host: &str, value: &str) -> Result<String> {
    let (acct, _) = crate::auto::find_account(&cfg.dns_accounts, host)?;
    let done = "wait about a minute, then press Verify on the site";
    if let Provider::Dynv6 { .. } = &acct.kind {
        let z = records::zones(&acct.kind)?
            .into_iter()
            .filter(|z| host == z.name || host.ends_with(&format!(".{}", z.name)))
            .max_by_key(|z| z.name.len())
            .context("no zone of yours contains that host")?;
        let name = host
            .strip_suffix(&format!(".{}", z.name))
            .unwrap_or("")
            .to_string();
        let have = records::records(&acct.kind, z.id)?;
        let old: Vec<u64> = outdated(&have, &name, value).iter().map(|r| r.id).collect();
        let there = have.iter().any(|r| {
            r.typ == "TXT"
                && r.name.eq_ignore_ascii_case(&name)
                && r.data.trim_matches('"') == value
        });
        if !there {
            if let Some(r) = have
                .iter()
                .find(|r| r.typ == "CNAME" && r.name.eq_ignore_ascii_case(&name))
            {
                bail!(
                    "{host} is an alias (CNAME to {}), and an alias cannot carry a text too",
                    r.data
                );
            }
            records::add(
                &acct.kind,
                z.id,
                &Rec {
                    typ: "TXT".into(),
                    name,
                    data: value.into(),
                    ..Default::default()
                },
            )?;
        }
        // only once the new one is in place
        for id in old {
            records::delete(&acct.kind, z.id, id)?;
        }
        return Ok(if there {
            format!("the record is there already: {done}")
        } else {
            format!("added: {done}")
        });
    }
    if !acct.kind.can_txt() {
        bail!("'{}' cannot make text records", acct.name);
    }
    acct.kind.set_txt(host, value)?;
    Ok(format!("added: {done}"))
}
