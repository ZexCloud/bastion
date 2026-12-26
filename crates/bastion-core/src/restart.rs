//! Restart everything Bastion runs, in an order that keeps the sites away as shortly as possible.
//! What was stopped on purpose stays stopped. Tunnels are left alone: the user may be connected
//! through one.

use crate::{
    apps,
    config::Config,
    daemon, engine,
    paths::Home,
    plugins, ports,
    service::{Service, Status},
};
use anyhow::{Result, bail};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Item {
    Service(Service),
    /// a public port of the Ports tab
    Port(u16),
    /// an app in a container
    App(String),
    /// the programs of a plugin
    Plugin(String),
    /// Bastion's own background process
    Daemon,
}

impl Item {
    pub fn title(&self) -> String {
        match self {
            Self::Service(s) => format!("{} ({})", s.title(), s.id()),
            Self::Port(p) => format!("port {p}"),
            Self::App(n) => format!("app {n}"),
            Self::Plugin(n) => format!("programs of the plugin {n}"),
            Self::Daemon => "Bastion's background process".into(),
        }
    }
}

/// What runs, or should: in the order in which it is restarted.
pub fn items(h: &Home, cfg: &Config) -> Vec<Item> {
    let up = |s: &Service| matches!(s.status(h), Status::Running(_)) || s.lost(h);
    let mut v = vec![];
    // first those the proxies lead to
    for s in [Service::Hickory, Service::Girust, Service::Stalwart] {
        if up(&s) {
            v.push(Item::Service(s));
        }
    }
    let apps = cfg.containers.apps.iter().filter(|a| a.enabled);
    v.extend(apps.map(|a| Item::App(a.name.clone())));
    for p in cfg.plugins.list.iter().filter(|p| p.enabled) {
        if !plugins::service::names(h, &p.name).is_empty() {
            v.push(Item::Plugin(p.name.clone()));
        }
    }
    for s in [Service::Rpxy, Service::RpxyL4] {
        if up(&s) {
            v.push(Item::Service(s));
        }
    }
    v.extend(
        ports::plan(h, cfg)
            .instances
            .iter()
            .filter(|i| ports::instance_known(h, i.port))
            .map(|i| Item::Port(i.port)),
    );
    if daemon::status(h).is_some() || daemon::has_work(cfg) {
        v.push(Item::Daemon);
    }
    v
}

fn one(h: &Home, cfg: &Config, i: &Item) -> Result<()> {
    match i {
        Item::Service(s) => {
            // find out what would keep it from starting while the old one still runs
            if let Some(why) = s.nothing_to_serve(h, cfg) {
                bail!("{why}");
            }
            if s.binary(h).is_none() {
                bail!("{} is not installed", s.id());
            }
            s.write_config(h, cfg)?;
            s.stop(h)?;
            s.start(h, cfg).map(|_| ())
        }
        Item::Port(p) => ports::restart_instance(h, cfg, *p),
        Item::App(n) => {
            let Some(a) = cfg.containers.apps.iter().find(|a| &a.name == n) else {
                return Ok(());
            };
            let e = engine::open(&cfg.containers.engine)?;
            if e.list()?.iter().any(|c| c.name == a.container()) {
                e.stop(&a.container())?;
            }
            apps::apply(cfg, a).map(|_| ())
        }
        Item::Plugin(n) => {
            for (name, r) in plugins::service::restart(h, n) {
                r.map_err(|e| e.context(name))?;
            }
            Ok(())
        }
        Item::Daemon => {
            daemon::stop(h)?;
            daemon::start(h).map(|_| ())
        }
    }
}

/// Restart these one after the other. One that fails does not keep the others from their turn.
/// `say` hears about each before its turn (`None`) and after it.
pub fn run(
    h: &Home,
    cfg: &Config,
    items: &[Item],
    say: &mut dyn FnMut(&Item, Option<&Result<()>>),
) -> bool {
    let mut fine = true;
    for i in items {
        say(i, None);
        let r = one(h, cfg, i);
        fine &= r.is_ok();
        say(i, Some(&r));
    }
    fine
}
