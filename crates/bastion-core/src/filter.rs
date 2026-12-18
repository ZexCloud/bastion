//! Filtering interfaces the way you would with `ip -br a | grep ...`.
//!
//! Each interface becomes one line in `ip -br address` format (`name STATE addr addr`), and the
//! user's filter is a chain of grep stages: `grep -v '^br-' | grep -v veth | 172\.`
//! (the word `grep` is optional). Supported flags: -v -i -w -F -E and -e PATTERN.

use crate::{netinfo::Iface, ui::IfaceView};
use regex::{Regex, RegexBuilder};

/// What `ip -br a` would print for this interface.
pub fn ip_br_line(i: &Iface) -> String {
    let st = match i.state.as_str() {
        "up" => "UP",
        "down" => "DOWN",
        "lowerlayerdown" => "LOWERLAYERDOWN",
        _ => "UNKNOWN",
    };
    format!("{:<16} {:<8} {}", i.name, st, i.addrs.join(" "))
}

#[derive(Debug)]
struct Stage {
    re: Regex,
    invert: bool,
}

#[derive(Debug, Default)]
pub struct Grep {
    stages: Vec<Stage>,
}

impl Grep {
    pub fn is_empty(&self) -> bool {
        self.stages.is_empty()
    }
    pub fn matches(&self, line: &str) -> bool {
        self.stages.iter().all(|s| s.re.is_match(line) != s.invert)
    }
}

/// Shell-ish word splitting: spaces separate, '...' and "..." group.
fn words(s: &str) -> Result<Vec<String>, String> {
    let mut out = vec![];
    let mut cur = String::new();
    let mut has = false;
    let mut q: Option<char> = None;
    for c in s.chars() {
        match (q, c) {
            (Some(x), c) if c == x => q = None,
            (Some(_), c) => cur.push(c),
            (None, '\'' | '"') => {
                q = Some(c);
                has = true;
            }
            (None, c) if c.is_whitespace() => {
                if has || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                    has = false;
                }
            }
            (None, c) => cur.push(c),
        }
    }
    if q.is_some() {
        return Err("unclosed quote".into());
    }
    if has || !cur.is_empty() {
        out.push(cur);
    }
    Ok(out)
}

fn stage(text: &str) -> Result<Stage, String> {
    let mut w = words(text)?;
    if w.first().map(String::as_str) == Some("grep") {
        w.remove(0);
    }
    let (mut invert, mut icase, mut word, mut fixed) = (false, false, false, false);
    let mut pat: Option<String> = None;
    let mut it = w.into_iter();
    while let Some(t) = it.next() {
        if pat.is_none() && t.len() > 1 && t.starts_with('-') && !t.starts_with("--") {
            let mut chars = t[1..].chars();
            while let Some(c) = chars.next() {
                match c {
                    'v' => invert = true,
                    'i' => icase = true,
                    'w' => word = true,
                    'F' => fixed = true,
                    'E' => {}
                    'e' => {
                        let rest: String = chars.by_ref().collect();
                        pat = Some(if rest.is_empty() {
                            it.next().ok_or("-e needs a pattern")?
                        } else {
                            rest
                        });
                    }
                    other => return Err(format!("unsupported grep flag -{other}")),
                }
            }
        } else if pat.is_none() {
            pat = Some(t);
        } else {
            return Err(format!(
                "unexpected '{t}' (quote patterns that contain spaces)"
            ));
        }
    }
    let mut p = pat.ok_or("a grep stage needs a pattern")?;
    if fixed {
        p = regex::escape(&p);
    }
    if word {
        p = format!(r"\b(?:{p})\b");
    }
    let re = RegexBuilder::new(&p)
        .case_insensitive(icase)
        .build()
        .map_err(|e| {
            format!(
                "bad pattern: {}",
                e.to_string().lines().last().unwrap_or("")
            )
        })?;
    Ok(Stage { re, invert })
}

/// Turn the user's text into a filter. Empty text means "show everything".
pub fn compile(spec: &str) -> Result<Grep, String> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Ok(Grep::default());
    }
    // stages are separated by `| grep`; a bare `|` stays regex alternation
    let sep = Regex::new(r"\|\s*grep\b").unwrap();
    let mut stages = vec![];
    for part in sep.split(spec) {
        stages.push(stage(part)?);
    }
    Ok(Grep { stages })
}

fn is_bridge(n: &str) -> bool {
    n.starts_with("br-") || n == "docker0" || n.starts_with("virbr")
}

/// Should this interface be listed under the current view settings?
pub fn visible(i: &Iface, v: &IfaceView, grep: &Grep) -> bool {
    !(v.hide_loopback && i.name == "lo"
        || v.hide_bridges && is_bridge(&i.name)
        || v.hide_veth && i.name.starts_with("veth")
        || v.hide_down && !i.up)
        && (grep.is_empty() || grep.matches(&ip_br_line(i)))
}
