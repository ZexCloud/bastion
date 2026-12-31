use crate::{
    form::{Form, Outcome},
    net,
    term::Terminals,
    theme::*,
};
use bastion_core::{Config, Home, netinfo};
use ratatui::{
    Frame,
    crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    layout::{Constraint, Layout, Rect},
    style::Style,
    text::{Line, Span},
    widgets::{Clear, List, ListItem, ListState, Paragraph, TableState},
};
use std::{
    collections::{HashMap, VecDeque},
    sync::mpsc,
    time::Instant,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Module {
    Networking,
    Terminal,
    Mail,
    Files,
    Git,
    Containers,
    Plugins,
    /// the section of a plugin, by its place in the settings
    Plugin(usize),
}

impl Module {
    /// Bastion's own; plugins add more, see [`App::modules`].
    pub const ALL: [Module; 7] = [
        Self::Networking,
        Self::Terminal,
        Self::Mail,
        Self::Files,
        Self::Git,
        Self::Containers,
        Self::Plugins,
    ];
    pub fn title(self) -> &'static str {
        match self {
            Self::Networking => "Networking",
            Self::Terminal => "Terminal",
            Self::Mail => "Mail & Cloud",
            Self::Files => "Files",
            Self::Git => "Git",
            Self::Containers => "Containers",
            Self::Plugins | Self::Plugin(_) => "Plugins",
        }
    }
    pub fn icon(self) -> &'static str {
        match self {
            Self::Networking => "◈",
            Self::Terminal => "▣",
            Self::Mail => "✉",
            Self::Files => "▤",
            Self::Git => "⑂",
            Self::Containers => "▦",
            Self::Plugins | Self::Plugin(_) => "✚",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum NetTab {
    Overview,
    Ports,
    Proxy,
    L4,
    Wireguard,
    Dns,
    Nameserver,
    Ddns,
    Certs,
    Zones,
}
impl NetTab {
    pub const ALL: [NetTab; 10] = [
        Self::Overview,
        Self::Ports,
        Self::Proxy,
        Self::L4,
        Self::Wireguard,
        Self::Dns,
        Self::Nameserver,
        Self::Ddns,
        Self::Certs,
        Self::Zones,
    ];
    pub fn title(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Ports => "Ports",
            Self::Proxy => "HTTP proxy",
            Self::L4 => "L4 proxy",
            Self::Wireguard => "WireGuard",
            Self::Dns => "Resolver",
            Self::Nameserver => "DNS server",
            Self::Ddns => "DDNS",
            Self::Certs => "Certs",
            Self::Zones => "Zones",
        }
    }
}

/// What a submitted form means.
#[derive(Clone)]
pub enum FormId {
    App(Option<usize>),
    ProxySettings,
    Route(Option<usize>),
    L4Settings,
    WgIface,
    WgClient(usize),
    DnsCustom,
    NsZone,
    NsRecord(usize, Option<usize>),
    NsSettings,
    HomeDns,
    GitSettings,
    GitSetup,
    GitPromote,
    MailSetup,
    NewFolder,
    Container(Option<usize>),
    Engine,
    SudoDocker,
    PluginAdd,
    Buckets,
    /// the plugin's id
    PluginSettings(String),
    RemovePlugin(String),
    /// a form a plugin opened: its id, the form's id, the fields' keys
    Plugin(String, String, Vec<String>),
    /// the app's name
    RemoveApp(String),
    PutFile,
    GetFile(Box<bastion_core::files::Item>),
    /// the old name
    RenameFile(String),
    FileLimit,
    /// the account's id
    Quota(String),
    BackupSettings,
    RemoteKind,
    /// kind, and which one is changed
    Remote(bastion_core::remote::Kind, Option<usize>),
    /// which backup
    Restore(std::path::PathBuf),
    MailAccount,
    /// the account's id
    MailPassword(String),
    IfaceFilter,
    ThemeColors,
    DdnsAccount(Option<usize>),
    DdnsEntry(Option<usize>),
    DdnsSettings,
    Cert(Option<usize>),
    Port(Option<usize>),
    Site(Option<usize>),
    Group(bastion_core::groups::Class, usize),
    GroupRename(String),
    Updates,
    /// the sudo password, asked for when the update has to write a root-owned folder
    Sudo(Box<bastion_core::selfupdate::Update>),
    RemoteRec(Option<usize>),
    RemoteZone,
    /// a text record that shows a domain is ours
    Proof,
    /// what to open afterwards: `true` = host a site, `false` = open a port
    ConnectDns(Option<bool>),
    SudoPorts,
    /// the sudo password for the service that starts Bastion at boot
    SudoService,
    /// run Bastion as a service account?
    Account,
    /// who may open it
    Members,
    /// the sudo password for a tunnel: up | down | sync, its name
    SudoTunnel(String, String),
}

#[derive(Clone)]
pub enum Action {
    DeleteApp(usize),
    DeleteRoute(usize),
    DeleteIface(usize),
    DeletePeer(usize, usize),
    DeleteZone(usize),
    DeleteRecord(usize, usize),
    DeleteAccount(usize),
    DeleteDdns(usize),
    DeleteCert(usize),
    CertOff(usize),
    DeletePort(usize),
    DeleteMailAccount(String),
    DeleteFile(String),
    TidyImages,
    /// a device with copies of the backups
    ForgetRemote(String),
    /// a question a plugin asked: its id, the question's id
    Plugin(String, String),
    /// mail with the outside world on or off
    MailSwitch(bool),
    Restore(
        Box<bastion_core::backup::Set>,
        Vec<bastion_core::backup::Part>,
    ),
    DeleteRemoteRec(usize),
    DeleteRemoteZone(usize),
    SelfUpdate(Box<bastion_core::selfupdate::Update>),
    Quit,
}

pub enum Modal {
    None,
    /// The theme picker: moving the selection previews the theme, Enter keeps it, Esc reverts.
    Themes(usize),
    Form(FormId, Form),
    Confirm(String, Action),
    /// the walkthroughs (`?`)
    Guide,
    /// problems and their fixes (`!`), with the selected one
    Health(usize),
    /// port forwarding on the router (`u` on the Ports tab)
    Router(usize),
    /// the ready-made apps
    Ready(usize),
    /// restart everything (`R`)
    Restart(usize),
    /// plugins from the buckets
    PluginReady(usize),
    /// may this plugin be installed?
    PluginAsk(Box<bastion_core::plugins::Candidate>),
    /// backups (`B`), with the selected one
    Backups(usize),
    /// other devices with copies of the backups
    Remotes(usize),
    /// the backups on one of them
    RemoteFiles(String, Vec<bastion_core::remote::File>, usize),
    /// which group to look at (`g`)
    Groups(usize),
    Text {
        title: String,
        lines: Vec<String>,
        scroll: u16,
    },
}

pub struct Msg {
    pub text: String,
    pub good: bool,
    pub at: Instant,
}

pub struct App {
    pub home: Home,
    pub cfg: Config,
    pub module: Module,
    pub tab: NetTab,
    pub modal: Modal,
    pub msg: Option<Msg>,
    pub quit: bool,
    pub tx: mpsc::Sender<Job>,
    pub rx: mpsc::Receiver<Job>,
    // selections
    pub sel_app: TableState,
    pub sel_route: TableState,
    pub sel_iface: TableState,
    pub sel_peer: TableState,
    pub sel_preset: TableState,
    /// does something on the way answer plain DNS itself? Asked once.
    pub dns_caught: Option<std::sync::Arc<std::sync::OnceLock<bool>>>,
    pub sel_zone: TableState,
    pub sel_rec: TableState,
    pub sel_ddns: TableState,
    pub sel_acct: TableState,
    pub sel_cert: TableState,
    pub sel_port: TableState,
    pub health: crate::health::Health,
    pub filter: bastion_core::groups::Filter,
    /// lesson and step shown by the guide
    pub guide: (usize, usize),
    pub zv: net::ZonesView,
    pub ddns_state: bastion_core::ddns::State,
    /// girust's answer to "do you still need first-run setup?", refreshed while the Git goal is open
    pub git_inst: Option<bastion_core::girust::Instance>,
    pub git_polled: Instant,
    pub mail: crate::mail::MailView,
    pub files: crate::files::FilesView,
    pub boxes: crate::containers::View,
    pub plugs: crate::plugins::Plugs,
    pub restart: crate::restart::Restart,
    /// open the dashboard again after closing it
    pub reopen: bool,
    pub iface_grep: bastion_core::filter::Grep,
    pub tunnels: Vec<bastion_core::tunnels::Tunnel>,
    pub tunnels_polled: Instant,
    pub sel_tunnel: usize,
    // live data
    pub ifaces: Vec<netinfo::Iface>,
    pub sys: bastion_core::sysinfo::Sys,
    pub sys_sampler: bastion_core::sysinfo::Sampler,
    pub sys_disks_at: Option<Instant>,
    pub rates: HashMap<String, (u64, u64)>,
    pub hist: HashMap<String, (VecDeque<u64>, VecDeque<u64>)>,
    pub listeners: Vec<netinfo::Listener>,
    pub wg_stats: HashMap<String, Vec<bastion_core::wg::PeerStat>>,
    pub last_sample: Instant,
    pub terms: Terminals,
    pub busy: Option<String>,
    /// the settings file as last read or written (time, size, inode)
    cfg_stamp: Stamp,
}

type Stamp = Option<(std::time::SystemTime, u64, u64)>;

fn stamp(h: &Home) -> Stamp {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(h.config_file()).ok()?;
    Some((m.modified().ok()?, m.len(), m.ino()))
}

/// Is every list in `new` the old one, at most with entries added at its end?
fn keeps_positions(old: &Config, new: &Config) -> bool {
    fn same<T>(a: &[T], b: &[T], n: impl Fn(&T) -> &str) -> bool {
        b.len() >= a.len() && a.iter().zip(b).all(|(x, y)| n(x) == n(y))
    }
    same(&old.ports, &new.ports, |x| &x.name)
        && same(&old.proxy.apps, &new.proxy.apps, |x| &x.name)
        && same(&old.l4.routes, &new.l4.routes, |x| &x.name)
        && same(&old.ddns.entries, &new.ddns.entries, |x| &x.name)
        && same(&old.dns_accounts, &new.dns_accounts, |x| &x.name)
        && same(&old.certs, &new.certs, |x| &x.name)
        && same(&old.nameserver.zones, &new.nameserver.zones, |x| &x.name)
        && same(&old.wireguard.interfaces, &new.wireguard.interfaces, |x| {
            &x.name
        })
        && old
            .nameserver
            .zones
            .iter()
            .zip(&new.nameserver.zones)
            .all(|(a, b)| b.records.len() >= a.records.len())
        && old
            .wireguard
            .interfaces
            .iter()
            .zip(&new.wireguard.interfaces)
            .all(|(a, b)| same(&a.peers, &b.peers, |x| &x.name))
}

/// Results of background work.
pub enum Job {
    /// the service account is there: open the dashboard again, as it
    Moved,
    Done(String),
    Failed(String),
    /// the report of the end-to-end checks
    Checked(Vec<String>),
    /// the answer to "is there a newer Bastion?"
    Update(Option<Box<bastion_core::selfupdate::Update>>),
    /// Ports were applied; `changes` still have to go into the config
    Provisioned {
        changes: bastion_core::auto::Changes,
        ok: bool,
        text: String,
    },
    /// an app in a container that could not be set up, and why
    AppFailed(String, String),
    /// another device for the backups works; what to say
    RemoteReady(Box<bastion_core::remote::Remote>, String),
    RemoteFiles(String, Vec<bastion_core::remote::File>),
    /// a backup came from another device
    Fetched(String),
    /// a plugin was fetched and looked at
    Plugin(Box<bastion_core::plugins::Candidate>),
    /// a folder of an account, and what to say about what was done in it
    Files(
        bastion_core::files::Place,
        Result<Vec<bastion_core::files::Item>, String>,
        Option<Result<String, String>>,
    ),
    /// Stalwart was set up: the settings to keep
    MailReady(Box<bastion_core::stalwart::StalwartConfig>),
    /// its accounts (`msg` = what to tell the user)
    MailAccounts(
        Result<Vec<bastion_core::stalwart::Account>, String>,
        Option<String>,
    ),
    /// zones of a DNS account (`msg` = what to tell the user)
    Zones {
        acct: String,
        res: Result<Vec<bastion_core::records::Zone>, String>,
        msg: Option<String>,
    },
    Recs {
        acct: String,
        zone: u64,
        res: Result<Vec<bastion_core::records::Rec>, String>,
        msg: Option<String>,
    },
}

impl App {
    pub fn new(home: Home, cfg: Config) -> Self {
        let (tx, rx) = mpsc::channel();
        let sel = || {
            let mut s = TableState::default();
            s.select(Some(0));
            s
        };
        let grep = bastion_core::filter::compile(&cfg.ui.interfaces.grep).unwrap_or_default();
        let mut a = App {
            terms: Terminals::default(),
            home,
            cfg,
            module: Module::Networking,
            tab: NetTab::Overview,
            modal: Modal::None,
            msg: None,
            quit: false,
            tx,
            rx,
            sel_app: sel(),
            sel_route: sel(),
            sel_iface: sel(),
            sel_peer: sel(),
            sel_preset: sel(),
            dns_caught: None,
            sel_zone: sel(),
            sel_rec: sel(),
            sel_ddns: sel(),
            sel_acct: sel(),
            sel_cert: sel(),
            sel_port: sel(),
            guide: (0, 0),
            health: Default::default(),
            filter: Default::default(),
            zv: Default::default(),
            ddns_state: Default::default(),
            git_inst: None,
            iface_grep: grep,
            tunnels: vec![],
            tunnels_polled: Instant::now() - std::time::Duration::from_secs(60),
            sel_tunnel: 0,
            git_polled: Instant::now() - std::time::Duration::from_secs(60),
            mail: Default::default(),
            files: Default::default(),
            boxes: Default::default(),
            plugs: Default::default(),
            restart: Default::default(),
            reopen: false,
            ifaces: vec![],
            rates: HashMap::new(),
            hist: HashMap::new(),
            listeners: vec![],
            wg_stats: HashMap::new(),
            last_sample: Instant::now(),
            sys: Default::default(),
            sys_sampler: Default::default(),
            sys_disks_at: None,
            busy: None,
            cfg_stamp: None,
        };
        a.cfg_stamp = stamp(&a.home);
        a.sample();
        // first run on a fresh install: show the walkthrough once
        if !a.cfg.ui.seen_guide && a.cfg.ports.is_empty() && a.cfg.proxy.apps.is_empty() {
            crate::guide::open(&mut a);
        }
        a
    }

    pub fn say(&mut self, text: impl Into<String>, good: bool) {
        self.msg = Some(Msg {
            text: text.into(),
            good,
            at: Instant::now(),
        });
    }

    pub fn save(&mut self) {
        match self.cfg.save(&self.home) {
            Err(e) => self.say(format!("could not save the settings: {e:#}"), false),
            Ok(clash) => {
                // when nobody else wrote, memory and file agree and `sync_settings` has nothing to do
                self.sync_settings(true);
                if !clash.is_empty() {
                    self.say(
                        format!(
                            "also changed outside this dashboard: {}. What you entered here was kept",
                            clash.join(", ")
                        ),
                        false,
                    );
                }
            }
        }
        self.health.changed();
    }

    /// Take over what somebody else wrote to the settings file. `saving` = in the middle of an
    /// action that may still use positions in the lists, so take only what keeps those valid;
    /// the rest follows on the next tick.
    fn sync_settings(&mut self, saving: bool) {
        let now = stamp(&self.home);
        if now == self.cfg_stamp || now.is_none() {
            return;
        }
        let new = match Config::load(&self.home) {
            Ok(c) => c,
            Err(e) => {
                self.cfg_stamp = now;
                self.say(
                    format!(
                        "the settings file was changed and has a mistake, so it is ignored: {e:#}"
                    ),
                    false,
                );
                return;
            }
        };
        if new.same_as(&self.cfg) {
            self.cfg = new;
            self.cfg_stamp = now;
            return;
        }
        if saving && !keeps_positions(&self.cfg, &new) {
            return;
        }
        // a plugin opening a port is no news
        let mut same = self.cfg.clone();
        same.plugins.open.clone_from(&new.plugins.open);
        let quiet = saving || same.same_as(&new);
        self.cfg_stamp = now;
        self.cfg = new;
        let _ = crate::theme::apply(&self.cfg.ui.theme, &self.cfg.ui.colors);
        if let Ok(g) = bastion_core::filter::compile(&self.cfg.ui.interfaces.grep) {
            self.iface_grep = g;
        }
        net::clamp(self);
        self.health.changed();
        if !quiet {
            self.say(
                "settings were changed outside this dashboard: reloaded",
                true,
            );
        }
    }

    /// Run slow work (downloads, wg-quick) off the UI thread.
    pub fn spawn(
        &mut self,
        what: &str,
        f: impl FnOnce() -> anyhow::Result<String> + Send + 'static,
    ) {
        if self.busy.is_some() {
            self.say("busy, wait for the current task", false);
            return;
        }
        self.busy = Some(what.into());
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(match f() {
                Ok(s) => Job::Done(s),
                Err(e) => Job::Failed(format!("{e:#}")),
            });
        });
    }

    fn modal_is_none(&self) -> bool {
        matches!(self.modal, Modal::None)
    }

    /// Like [`App::spawn`] for work whose result is more than a message.
    pub fn spawn_job(&mut self, what: &str, f: impl FnOnce() -> Job + Send + 'static) {
        if self.busy.is_some() {
            return;
        }
        self.busy = Some(what.into());
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
    }

    /// Called about once a second and on any event.
    pub fn tick(&mut self) {
        // an open form or question refers to entries by position: wait until it is closed
        if matches!(
            self.modal,
            Modal::None
                | Modal::Health(_)
                | Modal::Backups(_)
                | Modal::Router(_)
                | Modal::Guide
                | Modal::Text { .. }
        ) {
            self.sync_settings(false);
        }
        crate::health::tick(self);
        while let Ok(j) = self.rx.try_recv() {
            self.busy = None;
            match j {
                Job::Done(s) => self.say(s, true),
                Job::Moved => {
                    self.reopen = true;
                    self.quit = true;
                }
                Job::Failed(s) => self.say(s, false),
                Job::Checked(lines) => {
                    self.modal = Modal::Text {
                        title: "Checks (↑/↓ scroll, Esc close)".into(),
                        lines,
                        scroll: 0,
                    }
                }
                Job::Zones { acct, res, msg } if acct == self.zv.acct => match res {
                    Ok(z) => {
                        self.zv.zones = z;
                        self.zv.error.clear();
                        let n = self.zv.zones.len();
                        self.zv.sel_zone.select(if n == 0 {
                            None
                        } else {
                            Some(self.zv.sel_zone.selected().unwrap_or(0).min(n - 1))
                        });
                        self.zv.rec_zone = None;
                        if let Some(m) = msg {
                            self.say(m, true);
                        }
                    }
                    Err(e) => {
                        self.zv.error = e.clone();
                        self.say(e, false);
                    }
                },
                Job::Recs {
                    acct,
                    zone,
                    res,
                    msg,
                } if acct == self.zv.acct => match res {
                    Ok(r) => {
                        self.zv.recs = r;
                        self.zv.rec_zone = Some(zone);
                        self.zv.error.clear();
                        let n = self.zv.recs.len();
                        self.zv.sel_rec.select(if n == 0 {
                            None
                        } else {
                            Some(self.zv.sel_rec.selected().unwrap_or(0).min(n - 1))
                        });
                        if n == 0 {
                            self.zv.in_recs = false;
                        }
                        if let Some(m) = msg {
                            self.say(m, true);
                        }
                    }
                    Err(e) => {
                        self.zv.rec_zone = Some(zone);
                        self.zv.error = e.clone();
                        self.say(e, false);
                    }
                },
                Job::Zones { .. } | Job::Recs { .. } => {}
                Job::Plugin(c) => crate::plugins::fetched(self, *c),
                Job::RemoteReady(r, m) => crate::remotes::ready(self, *r, m),
                Job::RemoteFiles(n, v) => self.modal = Modal::RemoteFiles(n, v, 0),
                Job::Fetched(n) => crate::remotes::fetched(self, &n),
                Job::AppFailed(name, why) => crate::containers::failed(self, name, why),
                Job::Files(at, r, msg) => crate::files::loaded(self, at, r, msg),
                Job::MailReady(c) => crate::mail::ready(self, *c),
                Job::MailAccounts(r, msg) => crate::mail::loaded(self, r, msg),
                Job::Provisioned { changes, ok, text } => {
                    if !changes.is_empty() {
                        changes.apply(&mut self.cfg);
                        self.save();
                    }
                    let mut text = text;
                    let mut ok = ok;
                    // certificates and address updates happen in the background process
                    if bastion_core::daemon::has_work(&self.cfg)
                        && let Err(e) = bastion_core::daemon::start(&self.home)
                    {
                        ok = false;
                        text = format!("{text} · background process: {e:#}");
                    }
                    self.say(text, ok);
                }
                Job::Update(None) => self.say("no release published for this CPU yet", false),
                Job::Update(Some(u)) if !u.newer => self.say(
                    format!(
                        "Bastion {} is the newest {}",
                        u.current,
                        if self.cfg.update.prereleases {
                            "version"
                        } else {
                            "stable release"
                        }
                    ),
                    true,
                ),
                Job::Update(Some(u)) => {
                    let others = bastion_core::procs::windows(&self.home).len();
                    self.modal = Modal::Confirm(
                        format!(
                            "Update Bastion {} → {}? It is checked against SHA256SUMS first; services keep running.{}",
                            u.current,
                            u.tag,
                            if others > 0 {
                                format!(" {others} more open here: close them first.")
                            } else {
                                String::new()
                            }
                        ),
                        Action::SelfUpdate(u),
                    )
                }
            }
        }
        if self.module == Module::Networking && self.tab == NetTab::Zones && self.modal_is_none() {
            net::zones_autoload(self);
        }
        if self.module == Module::Mail && self.modal_is_none() {
            crate::mail::autoload(self);
        }
        if self.module == Module::Containers {
            crate::containers::tick(self);
        }
        crate::plugins::tick(self);
        crate::restart::tick(self);
        if self.module == Module::Files && self.modal_is_none() {
            crate::files::autoload(self);
        }
        if self.last_sample.elapsed().as_millis() >= 1000 {
            self.sample();
        }
        if let Some(m) = &self.msg {
            if m.at.elapsed().as_secs() > 12 {
                self.msg = None;
            }
        }
    }

    fn sample(&mut self) {
        let dt = self.last_sample.elapsed().as_secs_f64().max(0.2);
        let new = netinfo::interfaces();
        for i in &new {
            if let Some(old) = self.ifaces.iter().find(|o| o.name == i.name) {
                let r = (i.rx.saturating_sub(old.rx) as f64 / dt) as u64;
                let t = (i.tx.saturating_sub(old.tx) as f64 / dt) as u64;
                self.rates.insert(i.name.clone(), (r, t));
                let h = self.hist.entry(i.name.clone()).or_default();
                h.0.push_back(r);
                h.1.push_back(t);
                while h.0.len() > 120 {
                    h.0.pop_front();
                    h.1.pop_front();
                }
            }
        }
        self.ifaces = new;
        let disks_due = self
            .sys_disks_at
            .is_none_or(|t| t.elapsed().as_secs() >= 10);
        let old_disks = std::mem::take(&mut self.sys.disks);
        self.sys = self.sys_sampler.read(disks_due);
        if disks_due {
            self.sys_disks_at = Some(Instant::now());
        } else {
            self.sys.disks = old_disks;
        }
        // listeners are costlier (walks /proc); only needed on the overview
        if self.module == Module::Networking && self.tab == NetTab::Overview
            || self.listeners.is_empty()
        {
            self.listeners = netinfo::listeners();
        }
        let names: Vec<String> = self
            .cfg
            .wireguard
            .interfaces
            .iter()
            .filter(|i| i.is_up())
            .map(|i| i.name.clone())
            .collect();
        self.wg_stats.clear();
        if self.module == Module::Networking && self.tab == NetTab::Wireguard {
            for n in names {
                let st = bastion_core::wg::peer_stats(&n);
                self.wg_stats.insert(n, st);
            }
        }
        if self.module == Module::Networking && self.tab == NetTab::Ddns {
            self.ddns_state = bastion_core::ddns::load_state(&self.home);
        }
        if self.module == Module::Networking
            && matches!(self.tab, NetTab::Wireguard | NetTab::Overview)
            && self.tunnels_polled.elapsed().as_secs() >= 5
        {
            let managed: Vec<String> = self
                .cfg
                .wireguard
                .interfaces
                .iter()
                .map(|i| i.name.clone())
                .collect();
            self.tunnels = bastion_core::tunnels::detect(&self.ifaces, &managed);
            self.sel_tunnel = self.sel_tunnel.min(self.tunnels.len().saturating_sub(1));
            self.tunnels_polled = Instant::now();
        }
        if self.module == Module::Git
            && matches!(
                bastion_core::service::Service::Girust.status(&self.home),
                bastion_core::service::Status::Running(_)
            )
        {
            // girust logs every request, so ask rarely
            if self.git_polled.elapsed().as_secs() >= 4
                || self.git_inst.is_none() && self.git_polled.elapsed().as_secs() >= 2
            {
                self.git_inst = self.cfg.girust.instance();
                self.git_polled = Instant::now();
            }
        } else {
            self.git_inst = None;
        }
        self.last_sample = Instant::now();
    }

    // ---------------------------------------------------------------- input

    pub fn key(&mut self, k: KeyEvent) {
        if k.kind == KeyEventKind::Release {
            return;
        }
        // some terminals report Shift+Tab as Tab+SHIFT instead of BackTab
        let k = if k.code == KeyCode::Tab && k.modifiers.contains(KeyModifiers::SHIFT) {
            KeyEvent::new(KeyCode::BackTab, k.modifiers)
        } else {
            k
        };
        // modal first
        match std::mem::replace(&mut self.modal, Modal::None) {
            Modal::None => {}
            Modal::Guide => {
                crate::guide::key(self, k);
                return;
            }
            Modal::Health(sel) => {
                crate::health::key(self, sel, k);
                return;
            }
            Modal::Ready(sel) => {
                crate::containers::key_ready(self, sel, k);
                return;
            }
            Modal::PluginReady(sel) => {
                crate::plugins::key_ready(self, sel, k);
                return;
            }
            Modal::PluginAsk(c) => {
                crate::plugins::key_ask(self, c, k);
                return;
            }
            Modal::Restart(sel) => {
                crate::restart::key(self, sel, k);
                return;
            }
            Modal::Remotes(sel) => {
                crate::remotes::key(self, sel, k);
                return;
            }
            Modal::RemoteFiles(from, v, sel) => {
                crate::remotes::key_files(self, from, v, sel, k);
                return;
            }
            Modal::Backups(sel) => {
                crate::backups::key(self, sel, k);
                return;
            }
            Modal::Router(sel) => {
                net::router::key(self, sel, k);
                return;
            }
            Modal::Groups(sel) => {
                net::groups::key_modal(self, sel, k);
                return;
            }
            Modal::Form(id, mut form) => {
                match form.key(k) {
                    Outcome::Pending => self.modal = Modal::Form(id, form),
                    Outcome::Cancel => {}
                    Outcome::Submit => match net::submit(self, &id, &mut form) {
                        Ok(()) => {}
                        Err(e) => {
                            form.error = format!("{e:#}");
                            self.modal = Modal::Form(id, form);
                        }
                    },
                }
                return;
            }
            Modal::Themes(sel) => {
                self.theme_key(k, sel);
                return;
            }
            Modal::Confirm(t, a) => {
                // Ctrl+C on the quit question means "yes, really"
                if matches!(a, Action::Quit)
                    && k.code == KeyCode::Char('c')
                    && k.modifiers.contains(KeyModifiers::CONTROL)
                {
                    self.quit = true;
                    return;
                }
                match k.code {
                    KeyCode::Char('y') | KeyCode::Enter => net::run_action(self, a),
                    KeyCode::Char('n') | KeyCode::Esc => {}
                    _ => self.modal = Modal::Confirm(t, a),
                }
                return;
            }
            Modal::Text {
                title,
                lines,
                mut scroll,
            } => {
                match k.code {
                    KeyCode::Esc | KeyCode::Char('q') | KeyCode::Enter => {}
                    KeyCode::Down | KeyCode::Char('j') => {
                        scroll += 1;
                        self.modal = Modal::Text {
                            title,
                            lines,
                            scroll,
                        }
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        scroll = scroll.saturating_sub(1);
                        self.modal = Modal::Text {
                            title,
                            lines,
                            scroll,
                        }
                    }
                    _ => {
                        self.modal = Modal::Text {
                            title,
                            lines,
                            scroll,
                        }
                    }
                }
                return;
            }
        }

        // global module switching works everywhere, even inside the terminal
        if let KeyCode::F(n) = k.code {
            if let Some(m) = self.modules().get(n as usize - 1) {
                self.module = *m;
            }
            return;
        }
        // Alt+Up/Down (or Alt+Tab) move between goals everywhere; Alt+Left/Right switch tabs
        let alt = k.modifiers.contains(KeyModifiers::ALT);
        if alt {
            match k.code {
                KeyCode::Down | KeyCode::Tab => return self.cycle(1),
                KeyCode::Up | KeyCode::BackTab => return self.cycle(-1),
                KeyCode::Left | KeyCode::Right if self.module == Module::Networking => {
                    return net::key(self, KeyEvent::new(k.code, KeyModifiers::NONE));
                }
                _ => {}
            }
        }
        if self.module == Module::Terminal {
            // Tab / Shift+Tab belong to the shell
            self.terms.key(k, &self.cfg);
            return;
        }
        match k.code {
            KeyCode::Char('q') => {
                self.ask_quit();
                return;
            }
            KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                self.ask_quit();
                return;
            }
            KeyCode::Char('M') => {
                self.cfg.ui.mem_combined = !self.cfg.ui.mem_combined;
                self.save();
                return;
            }
            KeyCode::Char('?') => {
                crate::guide::open(self);
                return;
            }
            KeyCode::Char('!') => {
                crate::health::open(self);
                return;
            }
            KeyCode::Char('B') => {
                crate::backups::open(self);
                return;
            }
            KeyCode::Char('R') => {
                crate::restart::open(self);
                return;
            }
            KeyCode::Char('W') => {
                crate::account::open(self);
                return;
            }
            KeyCode::Char('U') => {
                crate::updates::open(self);
                return;
            }
            KeyCode::Char('T') => {
                let cur = crate::theme::PRESETS
                    .iter()
                    .position(|(n, _)| *n == self.cfg.ui.theme)
                    .unwrap_or(0);
                self.modal = Modal::Themes(cur);
                return;
            }
            KeyCode::Tab => {
                self.cycle(1);
                return;
            }
            KeyCode::BackTab => {
                self.cycle(-1);
                return;
            }
            _ => {}
        }
        match self.module {
            Module::Networking => net::key(self, k),
            Module::Git => crate::git::key(self, k),
            Module::Mail => crate::mail::key(self, k),
            Module::Files => crate::files::key(self, k),
            Module::Containers => crate::containers::key(self, k),
            Module::Plugins => crate::plugins::key(self, k),
            Module::Plugin(_) => crate::plugins::key_section(self, k),
            Module::Terminal => {}
        }
    }

    fn theme_key(&mut self, k: KeyEvent, sel: usize) {
        use crate::theme::{self, PRESETS};
        let n = PRESETS.len() + 1; // + "custom colours"
        let revert = |s: &mut Self| {
            let _ = theme::apply(&s.cfg.ui.theme, &s.cfg.ui.colors);
        };
        let preview = |s: &mut Self, i: usize| {
            if let Some((name, _)) = PRESETS.get(i) {
                let _ = theme::apply(name, &Default::default());
            }
            s.modal = Modal::Themes(i);
        };
        match k.code {
            KeyCode::Down | KeyCode::Char('j') | KeyCode::Tab => preview(self, (sel + 1) % n),
            KeyCode::Up | KeyCode::Char('k') | KeyCode::BackTab => preview(self, (sel + n - 1) % n),
            KeyCode::Esc | KeyCode::Char('q') => revert(self),
            KeyCode::Enter => match PRESETS.get(sel) {
                Some((name, _)) => {
                    self.cfg.ui.theme = (*name).into();
                    self.cfg.ui.colors.clear();
                    revert(self);
                    self.save();
                    self.say(format!("theme: {name}"), true);
                }
                None => {
                    revert(self);
                    net::open_theme_colors(self);
                }
            },
            _ => self.modal = Modal::Themes(sel),
        }
    }

    fn ask_quit(&mut self) {
        self.modal = Modal::Confirm("Quit Bastion? Services keep running.".into(), Action::Quit);
    }

    fn cycle(&mut self, d: i32) {
        let all = self.modules();
        let i = all.iter().position(|m| *m == self.module).unwrap_or(0) as i32;
        self.module = all[((i + d).rem_euclid(all.len() as i32)) as usize];
    }

    /// Every section, in the order of the sidebar and the F keys.
    pub fn modules(&self) -> Vec<Module> {
        let plugins = self.cfg.plugins.list.iter().enumerate();
        Module::ALL
            .into_iter()
            .chain(
                plugins
                    .filter(|(_, p)| p.enabled)
                    .map(|(i, _)| Module::Plugin(i)),
            )
            .collect()
    }

    pub fn paste(&mut self, s: &str) {
        if let Modal::Form(_, f) = &mut self.modal {
            if let crate::form::Kind::Text | crate::form::Kind::Secret = f.fields[f.focus].kind {
                f.fields[f.focus].value.push_str(s.trim_end());
            }
        } else if self.module == Module::Terminal {
            self.terms.paste(s);
        }
    }

    // --------------------------------------------------------------- render

    pub fn draw(&mut self, f: &mut Frame) {
        let area = f.area();
        f.render_widget(Block0, area);
        let rows = Layout::vertical([
            Constraint::Length(1),
            Constraint::Min(5),
            Constraint::Length(1),
        ])
        .split(area);
        self.header(f, rows[0]);
        let cols = Layout::horizontal([Constraint::Length(26), Constraint::Min(20)]).split(rows[1]);
        // goals keep a little spare room for future ones; the rest shows system resources
        let goals_h = (self.modules().len() as u16 + 3).min(cols[0].height);
        let side =
            Layout::vertical([Constraint::Length(goals_h), Constraint::Min(0)]).split(cols[0]);
        self.sidebar(f, side[0]);
        if side[1].height >= 4 {
            self.resources(f, side[1]);
        }
        match self.module {
            Module::Networking => net::draw(self, f, cols[1]),
            Module::Git => crate::git::draw(self, f, cols[1]),
            Module::Mail => crate::mail::draw(self, f, cols[1]),
            Module::Files => crate::files::draw(self, f, cols[1]),
            Module::Containers => crate::containers::draw(self, f, cols[1]),
            Module::Plugins => crate::plugins::draw(self, f, cols[1]),
            Module::Plugin(_) => crate::plugins::draw_section(self, f, cols[1]),
            Module::Terminal => {
                let c = self.cfg.clone();
                self.terms.draw(f, cols[1], &c)
            }
        }
        self.footer(f, rows[2]);
        match &self.modal {
            Modal::None => {}
            Modal::Themes(sel) => {
                use crate::theme::PRESETS;
                let h = (PRESETS.len() as u16 + 6).min(area.height);
                let w = 74.min(area.width);
                let r = Rect {
                    x: area.x + (area.width - w) / 2,
                    y: area.y + (area.height - h) / 2,
                    width: w,
                    height: h,
                };
                f.render_widget(Clear, r);
                let mut lines: Vec<Line> = PRESETS
                    .iter()
                    .enumerate()
                    .map(|(i, (n, d))| {
                        let on = i == *sel;
                        Line::from(vec![
                            Span::styled(if on { " ▌ " } else { "   " }, bold(accent())),
                            Span::styled(
                                format!("{n:<17}"),
                                if on { selected() } else { bold(text()) },
                            ),
                            Span::styled((*d).to_string(), dim()),
                        ])
                    })
                    .collect();
                let on = *sel >= PRESETS.len();
                lines.push(Line::from(vec![
                    Span::styled(if on { " ▌ " } else { "   " }, bold(accent())),
                    Span::styled(
                        "custom colours…   ",
                        if on { selected() } else { bold(text()) },
                    ),
                    Span::styled("edit single colours on top of the current theme", dim()),
                ]));
                lines.push(Line::raw(""));
                lines.push(hints(&[
                    ("↑/↓ Tab", "preview"),
                    ("Enter", "keep"),
                    ("Esc", "cancel"),
                ]));
                f.render_widget(Paragraph::new(lines).block(panel("Theme", true)), r);
            }
            Modal::Form(_, form) => form.render(f, area),
            Modal::Guide => crate::guide::draw(self, f, area),
            Modal::Health(sel) => crate::health::draw(self, f, area, *sel),
            Modal::Ready(sel) => crate::containers::draw_ready(f, area, *sel),
            Modal::PluginReady(sel) => crate::plugins::draw_ready(self, f, area, *sel),
            Modal::PluginAsk(c) => crate::plugins::draw_ask(self, f, area, c),
            Modal::Restart(sel) => crate::restart::draw(self, f, area, *sel),
            Modal::Remotes(sel) => crate::remotes::draw(self, f, area, *sel),
            Modal::RemoteFiles(n, v, sel) => crate::remotes::draw_files(f, area, n, v, *sel),
            Modal::Backups(sel) => crate::backups::draw(self, f, area, *sel),
            Modal::Router(sel) => net::router::draw(self, f, area, *sel),
            Modal::Groups(sel) => net::groups::draw_modal(self, f, area, *sel),
            Modal::Confirm(t, _) => {
                let w = (t.chars().count() as u16 + 8).clamp(30, area.width);
                let r = Rect {
                    x: area.x + (area.width - w) / 2,
                    y: area.y + area.height / 2 - 2,
                    width: w,
                    height: 5,
                };
                f.render_widget(Clear, r);
                f.render_widget(
                    Paragraph::new(vec![
                        Line::raw(""),
                        Line::from(Span::styled(t.clone(), bold(warn()))).centered(),
                        hints(&[("y", "yes"), ("n", "no")]).centered(),
                    ])
                    .block(panel("Confirm", true)),
                    r,
                );
            }
            Modal::Text {
                title,
                lines,
                scroll,
            } => {
                let w = (lines.iter().map(|l| l.chars().count()).max().unwrap_or(20) as u16 + 4)
                    .clamp(40, area.width);
                let h = (lines.len() as u16 + 4).clamp(8, area.height);
                let r = Rect {
                    x: area.x + (area.width - w) / 2,
                    y: area.y + (area.height - h) / 2,
                    width: w,
                    height: h,
                };
                f.render_widget(Clear, r);
                let body: Vec<Line> = lines.iter().map(|l| Line::raw(l.clone())).collect();
                f.render_widget(
                    Paragraph::new(body)
                        .scroll((*scroll, 0))
                        .block(panel(title.clone(), true)),
                    r,
                );
            }
        }
    }

    fn header(&self, f: &mut Frame, r: Rect) {
        let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
        let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
        let load = load
            .split_whitespace()
            .take(3)
            .collect::<Vec<_>>()
            .join(" ");
        let up = std::fs::read_to_string("/proc/uptime")
            .ok()
            .and_then(|s| {
                s.split_whitespace()
                    .next()
                    .and_then(|x| x.parse::<f64>().ok())
            })
            .map(|s| dur(s as u64))
            .unwrap_or_default();
        let left = Line::from(vec![
            Span::styled(" ◆ BASTION ", bold(accent())),
            Span::styled(format!("{}", host.trim()), bold(text())),
        ]);
        f.render_widget(
            Paragraph::new(left).style(Style::default().bg(panel_bg())),
            r,
        );
        let mut right = vec![];
        let n = self.health.issues.len();
        if n > 0 {
            right.push(Span::styled(
                format!("⚠ {n} problem{}: press !   ", if n == 1 { "" } else { "s" }),
                bold(warn()),
            ));
        }
        right.push(Span::styled(format!("load {load}   up {up} "), dim()));
        let right = Line::from(right).right_aligned();
        f.render_widget(
            Paragraph::new(right).style(Style::default().bg(panel_bg())),
            r,
        );
    }

    fn sidebar(&self, f: &mut Frame, r: Rect) {
        let all = self.modules();
        let w = if all.len() > 9 { 3 } else { 2 };
        let items: Vec<ListItem> = all
            .iter()
            .enumerate()
            .map(|(i, m)| {
                let on = *m == self.module;
                let style = if on {
                    selected()
                } else {
                    Style::default().fg(text())
                };
                let name = match m {
                    Module::Plugin(i) => {
                        let (icon, name) = crate::plugins::title(self, *i);
                        format!("{icon} {name}")
                    }
                    m => format!("{} {}", m.icon(), m.title()),
                };
                let key = if i < 12 {
                    format!(" F{:<w$}", i + 1)
                } else {
                    " ".repeat(w + 2)
                };
                ListItem::new(Line::from(vec![
                    Span::styled(key, dim()),
                    Span::styled(name, style),
                ]))
                .style(if on { selected() } else { Style::default() })
            })
            .collect();
        // keeps the current one in sight when there are many
        let mut st = ListState::default();
        st.select(all.iter().position(|m| *m == self.module));
        f.render_stateful_widget(List::new(items).block(panel("Goals", false)), r, &mut st);
    }

    fn resources(&self, f: &mut Frame, r: Rect) {
        let s = &self.sys;
        let inner_w = r.width.saturating_sub(2) as usize;
        let bar_w = inner_w.saturating_sub(5 + 1 + 11).clamp(4, 16);
        let gb = bastion_core::sysinfo::short_bytes;
        // label, bar, then the numbers on the same line when there is room
        let row = |label: &str, frac: f64, note: String| -> Line<'static> {
            let frac = frac.clamp(0.0, 1.0);
            let filled = (frac * bar_w as f64).round() as usize;
            Line::from(vec![
                Span::styled(format!("{label:<5}"), dim()),
                Span::styled("█".repeat(filled), Style::default().fg(level(frac))),
                Span::styled("░".repeat(bar_w - filled), Style::default().fg(border())),
                Span::styled(format!(" {note}"), Style::default().fg(level(frac))),
            ])
        };
        let ratio = |a: u64, b: u64| if b == 0 { 0.0 } else { a as f64 / b as f64 };
        let mut lines = vec![row("CPU", s.cpu, format!("{:.0}%", s.cpu * 100.0))];
        if self.cfg.ui.mem_combined {
            let used = s.ram_used + s.swap_used;
            let total = s.ram_total + s.swap_total;
            lines.push(row(
                "Mem",
                ratio(used, total),
                format!("{}/{}", gb(used), gb(total)),
            ));
        } else {
            lines.push(row(
                "RAM",
                ratio(s.ram_used, s.ram_total),
                format!("{}/{}", gb(s.ram_used), gb(s.ram_total)),
            ));
            match &s.zram {
                Some(z) => {
                    lines.push(row(
                        "zram",
                        ratio(z.stored, z.size),
                        format!("{}/{}", gb(z.stored), gb(z.size)),
                    ));
                    // how well it compresses, when that says something and nothing has to make room
                    let disks = if s.disks.is_empty() {
                        0
                    } else {
                        1 + s.disks.len()
                    };
                    let rest = usize::from(s.swap_total > 0) + disks;
                    if z.stored >= 1_048_576
                        && z.ram_used > 0
                        && lines.len() + 1 + rest + 2 <= r.height as usize
                    {
                        lines.push(Line::from(Span::styled(
                            format!(
                                "     in {} RAM ({:.1}x)",
                                gb(z.ram_used),
                                z.stored as f64 / z.ram_used as f64
                            ),
                            dim(),
                        )));
                    }
                }
                None => lines.push(Line::from(Span::styled("zram none", dim()))),
            }
            if s.swap_total > 0 {
                lines.push(row(
                    "Swap",
                    ratio(s.swap_used, s.swap_total),
                    format!("{}/{}", gb(s.swap_used), gb(s.swap_total)),
                ));
            }
        }
        // disks only when there is height left (needs the blank line + title + rows)
        let room = (r.height as usize).saturating_sub(2 + lines.len());
        if room >= 2 && !s.disks.is_empty() {
            lines.push(Line::from(Span::styled(
                "─ disks",
                Style::default().fg(border()),
            )));
            for d in s.disks.iter().take(room - 1) {
                let name = if d.mount == "/" {
                    "/".to_string()
                } else {
                    d.mount.rsplit('/').next().unwrap_or(&d.mount).to_string()
                };
                let name: String = name.chars().take(4).collect();
                lines.push(row(
                    &name,
                    ratio(d.used, d.total),
                    format!("{:.0}%", ratio(d.used, d.total) * 100.0),
                ));
            }
        }
        let title = if self.cfg.ui.mem_combined {
            "Resources · M split"
        } else {
            "Resources · M merge"
        };
        f.render_widget(Paragraph::new(lines).block(panel(title, false)), r);
    }

    fn footer(&self, f: &mut Frame, r: Rect) {
        let line = if let Some(b) = &self.busy {
            Line::from(Span::styled(format!(" ⏳ {b}…"), bold(warn())))
        } else if let Some(m) = &self.msg {
            Line::from(Span::styled(
                format!(
                    " {} {}",
                    if m.good { "✓" } else { "✗" },
                    m.text.lines().next().unwrap_or("")
                ),
                bold(if m.good { good() } else { bad() }),
            ))
        } else {
            if self.module == Module::Terminal {
                return f.render_widget(
                    Paragraph::new(hints(&[
                        ("F keys", "leave terminal (sessions keep running)"),
                        ("Alt+↑/↓", "prev/next goal"),
                        ("Alt+←/→", "switch tab"),
                    ]))
                    .style(Style::default().bg(panel_bg())),
                    r,
                );
            }
            let mut h = vec![
                ("?", "guide"),
                ("!", "health"),
                ("B", "backups"),
                ("F keys", "goals"),
                ("Tab/⇧Tab", "goal"),
                ("T", "theme"),
                ("U", "updates"),
                ("R", "restart all"),
                ("W", "access"),
            ];
            if self.module == Module::Networking {
                h.push(("←/→", "section"));
                h.push(("↑/↓", "select"));
            }
            if self.module == Module::Git {
                h.push(("s", "start/stop"));
                h.push(("c", "configure"));
            }
            h.push(("q", "quit (services keep running)"));
            hints(&h)
        };
        f.render_widget(
            Paragraph::new(line).style(Style::default().bg(panel_bg())),
            r,
        );
    }
}

struct Block0;
impl ratatui::widgets::Widget for Block0 {
    fn render(self, area: Rect, buf: &mut ratatui::buffer::Buffer) {
        buf.set_style(area, base());
    }
}
