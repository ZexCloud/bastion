//! Groups: a label on ports, sites, proxies, names, certificates and tunnels, so that things which
//! belong together ("nextcloud", "personal sites") can be looked at together.

use crate::config::Config;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    Port,
    App,
    Route,
    Ddns,
    Cert,
    Tunnel,
}

impl Class {
    pub const ALL: [Class; 6] = [
        Class::Port,
        Class::App,
        Class::Route,
        Class::Ddns,
        Class::Cert,
        Class::Tunnel,
    ];
    /// How many of these, in words.
    pub fn count(self, n: usize) -> String {
        let w = match self {
            Class::Port => "port row",
            Class::App => "proxy site",
            Class::Route => "L4 route",
            Class::Ddns => "DDNS name",
            Class::Cert => "certificate",
            Class::Tunnel => "tunnel",
        };
        format!("{n} {w}{}", if n == 1 { "" } else { "s" })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Filter {
    #[default]
    All,
    Group(String),
    Ungrouped,
}

impl Filter {
    pub fn label(&self) -> &str {
        match self {
            Filter::All => "everything",
            Filter::Group(g) => g,
            Filter::Ungrouped => "ungrouped",
        }
    }
}

pub fn len(cfg: &Config, c: Class) -> usize {
    match c {
        Class::Port => cfg.ports.len(),
        Class::App => cfg.proxy.apps.len(),
        Class::Route => cfg.l4.routes.len(),
        Class::Ddns => cfg.ddns.entries.len(),
        Class::Cert => cfg.certs.len(),
        Class::Tunnel => cfg.wireguard.interfaces.len(),
    }
}

/// The label itself, for reading and changing.
pub fn own(cfg: &mut Config, c: Class, i: usize) -> Option<&mut String> {
    match c {
        Class::Port => cfg.ports.get_mut(i).map(|x| &mut x.group),
        Class::App => cfg.proxy.apps.get_mut(i).map(|x| &mut x.group),
        Class::Route => cfg.l4.routes.get_mut(i).map(|x| &mut x.group),
        Class::Ddns => cfg.ddns.entries.get_mut(i).map(|x| &mut x.group),
        Class::Cert => cfg.certs.get_mut(i).map(|x| &mut x.group),
        Class::Tunnel => cfg.wireguard.interfaces.get_mut(i).map(|x| &mut x.group),
    }
}

/// The groups an item is in. Names and certificates Bastion made for a port row follow that row,
/// so one shared by two groups is in both.
pub fn of(cfg: &Config, c: Class, i: usize) -> Vec<String> {
    let label = match c {
        Class::Port => &cfg.ports[i].group,
        Class::App => &cfg.proxy.apps[i].group,
        Class::Route => &cfg.l4.routes[i].group,
        Class::Ddns => &cfg.ddns.entries[i].group,
        Class::Cert => &cfg.certs[i].group,
        Class::Tunnel => &cfg.wireguard.interfaces[i].group,
    };
    if !label.is_empty() {
        return vec![label.clone()];
    }
    let made_for = |h: &str| match c {
        Class::Ddns => {
            let e = &cfg.ddns.entries[i];
            e.auto && (h == e.host || h.ends_with(&format!(".{}", e.host)))
        }
        Class::Cert => cfg.certs[i].auto && cfg.certs[i].covers(h),
        _ => false,
    };
    let mut v: Vec<String> = cfg
        .ports
        .iter()
        .filter(|p| !p.group.is_empty() && made_for(&p.hostname.to_lowercase()))
        .map(|p| p.group.clone())
        .collect();
    v.sort();
    v.dedup();
    v
}

/// Positions of the items the filter lets through.
pub fn shown(cfg: &Config, c: Class, f: &Filter) -> Vec<usize> {
    (0..len(cfg, c))
        .filter(|i| match f {
            Filter::All => true,
            Filter::Ungrouped => of(cfg, c, *i).is_empty(),
            Filter::Group(g) => of(cfg, c, *i).contains(g),
        })
        .collect()
}

/// Every group in use.
pub fn names(cfg: &Config) -> Vec<String> {
    let mut m = BTreeMap::new();
    for c in Class::ALL {
        for i in 0..len(cfg, c) {
            for g in of(cfg, c, i) {
                m.insert(g, ());
            }
        }
    }
    m.into_keys().collect()
}

/// What is behind a filter, e.g. "2 port rows · 1 certificate".
pub fn summary(cfg: &Config, f: &Filter) -> String {
    let v: Vec<String> = Class::ALL
        .into_iter()
        .filter_map(|c| match shown(cfg, c, f).len() {
            0 => None,
            n => Some(c.count(n)),
        })
        .collect();
    if v.is_empty() {
        "nothing".into()
    } else {
        v.join(" · ")
    }
}

/// Rename a group everywhere; an empty new name dissolves it (nothing in it is deleted).
pub fn rename(cfg: &mut Config, old: &str, new: &str) {
    for c in Class::ALL {
        for i in 0..len(cfg, c) {
            if let Some(g) = own(cfg, c, i)
                && g == old
            {
                *g = new.trim().to_string();
            }
        }
    }
}

/// `typed`, spelled like an existing group that differs only in capitals.
pub fn tidy(cfg: &Config, typed: &str) -> String {
    let t = typed.trim();
    names(cfg)
        .into_iter()
        .find(|g| g.eq_ignore_ascii_case(t))
        .unwrap_or_else(|| t.to_string())
}
