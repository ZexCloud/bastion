mod account;
mod app;
mod backups;
mod containers;
mod files;
mod form;
mod git;
mod guide;
mod health;
mod mail;
mod net;
mod plugins;
mod remotes;
mod restart;
mod tabs;
mod term;
mod theme;
mod updates;

use anyhow::Result;
use bastion_core::{
    Config, Home,
    config::Addon,
    service::{Service, Status},
};
use clap::{Parser, Subcommand};
use ratatui::crossterm::{
    event::{self, DisableBracketedPaste, EnableBracketedPaste, Event},
    execute,
};
use std::{path::PathBuf, time::Duration};

#[derive(Parser)]
#[command(
    name = "bastion",
    version,
    about = "TUI control panel for a headless server"
)]
struct Cli {
    /// Where Bastion keeps its config, binaries and logs [env: BASTION_HOME, default ~/.bastion]
    #[arg(long, global = true)]
    home: Option<PathBuf>,
    /// set by the command that opened this one
    #[arg(long, hide = true)]
    helper: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Give Bastion an account of its own on this machine (asks for sudo; do not run it with sudo)
    Setup {
        /// take it away again; the account and its files stay
        #[arg(long)]
        remove: bool,
    },
    /// Who may open Bastion, when it has an account of its own
    Access {
        #[command(subcommand)]
        action: Option<AccessCmd>,
    },
    /// Show what is running (headless)
    Status,
    /// Test every website and port from name to app, and list settings that cannot work
    Doctor,
    /// Regenerate configs from bastion.toml and start any service that has entries (headless, good for boot scripts)
    Apply,
    /// Start a service: rpxy | rpxy-l4 | hickory-dns | girust | stalwart
    Start { service: String },
    /// Stop a service
    Stop { service: String },
    /// Restart everything that runs, or just one service
    Restart { service: Option<String> },
    /// Install a service: `girust` downloads the newest release, `girust-git` builds it from source
    /// (same for rpxy, rpxy-l4, hickory-dns)
    Install { service: String },
    /// The background process for dynamic DNS (and renewals): run | start | stop | status
    Daemon {
        #[command(subcommand)]
        action: DaemonCmd,
    },
    /// Dynamic DNS from the command line
    Ddns {
        #[command(subcommand)]
        action: DdnsCmd,
    },
    /// One pass of everything due (dynamic DNS, certificate renewal), then exit; for a systemd timer or cron
    Tick,
    /// Show a site (Fluxer, Discord...) that a domain is yours: adds the TXT record it asks for
    Prove {
        /// e.g. _fluxer.example.org
        host: String,
        /// e.g. fluxer-verification=...
        value: String,
    },
    /// Certificates (DNS-01, wildcards)
    Cert {
        #[command(subcommand)]
        action: CertCmd,
    },
    /// Update Bastion from its GitHub releases (stable only unless pre-releases are switched on)
    Update {
        /// only say whether a newer version exists
        #[arg(long)]
        check: bool,
        /// include pre-releases for this run
        #[arg(long)]
        pre: bool,
        /// install even if it is not newer (repair or go back to the newest release)
        #[arg(long)]
        force: bool,
        /// remember the choice: on | off
        #[arg(long, value_name = "on|off")]
        prereleases: Option<String>,
    },
    /// The Ports tab from the command line: list the entries, or `sync` to open/close what they ask for
    Ports {
        #[command(subcommand)]
        action: Option<PortsCmd>,
    },
    /// Apps in containers: list them, or fetch newer versions
    Apps {
        #[command(subcommand)]
        action: Option<AppsCmd>,
    },
    /// Plugins, which add sections: list, add, update, remove them, or start writing one
    Plugin {
        #[command(subcommand)]
        action: Option<PluginCmd>,
    },
    /// The DNS server for your home: show and test it, switch it on or off
    Dns {
        #[command(subcommand)]
        action: Option<DnsCmd>,
    },
    /// Backups of settings, sites, Mail & Cloud and the git server
    Backup {
        #[command(subcommand)]
        action: Option<BackupCmd>,
    },
    /// Port forwarding on the home router over UPnP: show it, switch it on or off
    Router {
        #[command(subcommand)]
        action: Option<RouterCmd>,
    },
    /// Add a command as a tab in the embedded terminal, e.g. `bastion addon add btop btop`
    Addon {
        #[command(subcommand)]
        action: AddonCmd,
    },
}

#[derive(Subcommand)]
enum AccessCmd {
    /// Show them (default)
    List,
    /// Let a user of this machine open Bastion
    Add { user: String },
    /// No longer
    Remove { user: String },
}

#[derive(Subcommand)]
enum PortsCmd {
    /// Show every entry and what it turned into (default)
    List,
    /// Start, reload and stop proxies so they match the entries
    Sync,
}

#[derive(Subcommand)]
enum AppsCmd {
    /// Show the apps (default)
    List,
    /// Fetch the newest version of one app, or of all
    Update { name: Option<String> },
    /// Make the containers as the settings describe them
    Apply,
}

#[derive(Subcommand)]
enum PluginCmd {
    /// Show the plugins (default)
    List,
    /// Add one: its name in a bucket (pumpkin), owner/name on GitHub, https://…/file.wasm or a file
    Add {
        from: String,
        /// agree to its permissions without being asked
        #[arg(long)]
        yes: bool,
    },
    /// Fetch the newest version of one, or of all
    Update {
        name: Option<String>,
        #[arg(long)]
        yes: bool,
    },
    /// Remove one; what it kept stays unless --data is given
    Remove {
        name: String,
        #[arg(long)]
        data: bool,
    },
    On {
        name: String,
    },
    Off {
        name: String,
    },
    /// Change one of its settings
    Set {
        name: String,
        key: String,
        value: String,
    },
    /// Show its log
    Log {
        name: String,
    },
    /// Lists of plugins: show what they offer (default), add or remove one, or make your own
    Bucket {
        #[command(subcommand)]
        action: Option<BucketCmd>,
    },
    /// Start writing one in Rust: makes a folder that builds
    New {
        folder: PathBuf,
    },
    /// Try a plugin's file without installing it: its manifest and its first screen, as JSON
    Check {
        file: String,
    },
}

#[derive(Subcommand)]
enum DnsCmd {
    /// What goes where, and whether it works (default)
    Test,
    /// Answer the devices at home; `--provider AdGuard`, `--opennic no`
    On {
        #[arg(long)]
        provider: Option<String>,
        #[arg(long, value_name = "yes|no")]
        opennic: Option<String>,
    },
    Off,
}

#[derive(Subcommand)]
enum BucketCmd {
    /// Show the buckets and their plugins (default)
    List,
    /// Add one: owner/name on GitHub, or https://…/bucket.json
    Add { bucket: String },
    /// Remove one; plugins from it stay
    Remove { bucket: String },
    /// Put plugin files into a bucket.json (made when missing), with their checksums
    Make {
        /// where the files will be found, e.g.
        /// https://github.com/owner/name/releases/download/files/
        #[arg(long)]
        url: String,
        #[arg(long, default_value = "bucket.json")]
        list: PathBuf,
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
}

#[derive(Subcommand)]
enum BackupCmd {
    /// Make one now
    Now,
    /// Show the ones there are (default)
    List,
    /// Bring back a backup: its folder, or its name from the list
    Restore {
        backup: String,
        /// only one part: settings | sites | cloud | git | apps | plugins
        #[arg(long)]
        only: Option<String>,
    },
    /// Make one every night
    On,
    /// No more nightly ones
    Off,
    /// Other devices that get copies, and how that went
    Devices,
    /// Copy the newest backup to the devices that do not have it, or to one
    Send { device: Option<String> },
    /// Show the backups on another device, or get one of them here
    Fetch {
        device: String,
        file: Option<String>,
    },
}

#[derive(Subcommand)]
enum RouterCmd {
    /// Show what the router forwards here, changing nothing (default)
    Status,
    /// Let Bastion forward the served ports and keep it that way
    On,
    /// Remove Bastion's forwards and leave the router alone
    Off,
    /// Check and repair the forwards now
    Sync,
    /// Leave one port alone, e.g. 80/tcp
    Skip { port: String },
    /// Forward a skipped port again
    Unskip { port: String },
}

#[derive(Subcommand)]
enum DaemonCmd {
    /// Run in the foreground (what `start` launches)
    Run,
    Start,
    Stop,
    Status,
    /// Run at boot under systemd (--system starts without a login and asks for sudo; otherwise a user unit)
    Install {
        #[arg(long)]
        system: bool,
    },
    /// Remove the systemd unit
    Uninstall {
        #[arg(long)]
        system: bool,
    },
}

#[derive(Subcommand)]
enum CertCmd {
    /// List certificates and when they expire
    Status,
    /// Request or renew now (all, or the named one)
    Issue { name: Option<String> },
    /// Use a certificate again
    On { name: String },
    /// Stop using and renewing a certificate, but keep it
    Off { name: String },
}

#[derive(Subcommand)]
enum DdnsCmd {
    /// Update every entry now, even if nothing changed
    Update,
    /// Show the last result of every entry
    Status,
}

#[derive(Subcommand)]
enum AddonCmd {
    Add { name: String, command: String },
    List,
    Remove { name: String },
}

fn svc(s: &str) -> Result<Service> {
    Service::ALL
        .into_iter()
        .find(|x| x.id() == s)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "unknown service '{s}' (rpxy | rpxy-l4 | hickory-dns | girust | stalwart)"
            )
        })
}

/// Names and certificates for the automatic Ports entries.
fn provision(home: &Home, cfg: &mut Config) -> Result<()> {
    let changes = bastion_core::auto::provision(home, cfg);
    if !changes.is_empty() {
        changes.apply(cfg);
        cfg.save(home)?;
    }
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    // these belong to the person who types them: root jobs of their own, and files where they are
    match &cli.cmd {
        Some(Cmd::Setup { remove }) => return setup(cli.home.as_deref(), *remove),
        Some(Cmd::Access { action }) => return access(action.as_ref()),
        Some(Cmd::Plugin {
            action:
                Some(
                    PluginCmd::New { .. }
                    | PluginCmd::Check { .. }
                    | PluginCmd::Bucket {
                        action: Some(BucketCmd::Make { .. }),
                    },
                ),
        }) => {}
        _ => {
            if let Some(code) =
                bastion_core::account::enter(cli.home.as_deref(), cli.helper.as_deref())?
            {
                std::process::exit(code);
            }
        }
    }
    let home = Home::discover(cli.home.as_deref());
    let new = !home.config_file().exists()
        && cli.home.is_none()
        && std::env::var_os("BASTION_HOME").is_none();
    home.ensure()?;
    if let Err(e) = Config::upgrade(&home) {
        eprintln!("settings: {e:#}");
    }
    let mut cfg = Config::load(&home)?;
    match cli.cmd {
        None => run_tui(home, cfg, new),
        // done above
        Some(Cmd::Setup { .. } | Cmd::Access { .. }) => Ok(()),
        Some(Cmd::Status) => {
            for s in Service::ALL {
                match s.status(&home) {
                    Status::Running(p) => println!("{:<8} running (pid {p})", s.id()),
                    Status::Stopped => println!(
                        "{:<8} stopped{}",
                        s.id(),
                        if s.binary(&home).is_none() {
                            " (not installed)"
                        } else {
                            ""
                        }
                    ),
                }
            }
            for i in bastion_core::ports::plan(&home, &cfg).instances {
                println!(
                    "{:<8} {} (port {})",
                    "rpxy-l4",
                    match bastion_core::ports::instance_status(&home, i.port) {
                        Status::Running(p) => format!("running (pid {p})"),
                        Status::Stopped => "stopped".to_string(),
                    },
                    i.port
                );
            }
            for i in &cfg.wireguard.interfaces {
                println!(
                    "{:<8} {} ({} peers)",
                    i.name,
                    if i.is_up() { "up" } else { "down" },
                    i.peers.len()
                );
            }
            for i in bastion_core::check::warnings(&home, &cfg) {
                println!("! {}", i.text);
            }
            Ok(())
        }
        Some(Cmd::Doctor) => {
            let (fine, lines) = bastion_core::check::doctor(&home, &cfg);
            for l in lines {
                println!("{l}");
            }
            if !fine {
                std::process::exit(1);
            }
            Ok(())
        }
        Some(Cmd::Apply) => {
            let px = bastion_core::ports::effective_proxy(&home, &cfg);
            if !px.apps.is_empty() {
                println!(
                    "rpxy: {}",
                    match Service::Rpxy.start(&home, &cfg) {
                        Ok(p) => format!("running (pid {p})"),
                        Err(e) => format!("{e:#}"),
                    }
                );
            }
            if !bastion_core::ports::effective_l4(&home, &cfg)
                .routes
                .is_empty()
                || cfg.l4.front
            {
                println!(
                    "rpxy-l4: {}",
                    match Service::RpxyL4.start(&home, &cfg) {
                        Ok(p) => format!("running (pid {p})"),
                        Err(e) => format!("{e:#}"),
                    }
                );
            }
            provision(&home, &mut cfg)?;
            let (_, lines) = bastion_core::ports::sync(&home, &cfg);
            for l in lines {
                println!("ports: {l}");
            }
            if bastion_core::daemon::has_work(&cfg) {
                match bastion_core::daemon::start(&home) {
                    Ok(p) => println!("background process: running (pid {p})"),
                    Err(e) => println!("background process: {e:#}"),
                }
            }
            for i in &cfg.wireguard.interfaces {
                if !i.is_up() {
                    match i
                        .write_conf(&home)
                        .and_then(|c| bastion_core::wg::wg_quick("up", &c))
                    {
                        Ok(_) => println!("{}: up", i.name),
                        Err(e) => println!("{}: {e:#}", i.name),
                    }
                }
            }
            if !cfg.dns.servers.is_empty() {
                match cfg.dns.apply(None) {
                    Ok(p) => println!("dns: wrote {p}"),
                    Err(e) => println!("dns: {e:#}"),
                }
            }
            Ok(())
        }
        Some(Cmd::Start { service }) => {
            let s = svc(&service)?;
            println!("{} running (pid {})", s.id(), s.start(&home, &cfg)?);
            Ok(())
        }
        Some(Cmd::Dns { action }) => {
            use bastion_core::{dns::PRESETS, homedns};
            match action {
                Some(DnsCmd::On { provider, opennic }) => {
                    let d = &mut cfg.nameserver.home;
                    if let Some(p) = provider {
                        let Some(x) = PRESETS.iter().find(|x| x.name.eq_ignore_ascii_case(&p))
                        else {
                            let all: Vec<&str> = PRESETS.iter().map(|p| p.name).collect();
                            anyhow::bail!("there are: {}", all.join(", "));
                        };
                        d.provider = x.name.into();
                    }
                    if let Some(o) = opennic {
                        d.opennic = o == "yes";
                    }
                    d.on = true;
                    cfg.save(&home)?;
                    println!("{}", homedns::apply(&home, &cfg)?);
                }
                Some(DnsCmd::Off) => {
                    cfg.nameserver.home.on = false;
                    cfg.save(&home)?;
                    println!("{}", homedns::apply(&home, &cfg)?);
                }
                None | Some(DnsCmd::Test) => {
                    let d = &cfg.nameserver.home;
                    if !d.on {
                        println!("off; `bastion dns on` switches it on");
                    } else {
                        println!("everything → {}", d.preset().name);
                        if d.opennic {
                            println!("OpenNIC → {}", d.endings().join(" "));
                        }
                        for r in &d.rules {
                            println!("{} → {}", r.zone, r.server);
                        }
                        for (what, ok, said) in homedns::check(&cfg) {
                            println!("{} {what}: {said}", if ok { "✓" } else { "✗" });
                        }
                    }
                    if homedns::intercepted() {
                        println!(
                            "! your router or provider answers plain DNS itself; only encrypted DNS gets through"
                        );
                    }
                }
            }
            Ok(())
        }
        Some(Cmd::Restart { service }) => {
            use bastion_core::restart;
            let items = match service {
                Some(s) => vec![restart::Item::Service(svc(&s)?)],
                None => restart::items(&home, &cfg),
            };
            if items.is_empty() {
                println!("nothing is running");
            }
            let fine = restart::run(&home, &cfg, &items, &mut |i, r| match r {
                None => {}
                Some(Ok(())) => println!("✓ {}", i.title()),
                Some(Err(e)) => println!("✗ {}: {e:#}", i.title()),
            });
            if !fine {
                std::process::exit(1);
            }
            Ok(())
        }
        Some(Cmd::Stop { service }) => {
            let s = svc(&service)?;
            s.stop(&home)?;
            println!("{} stopped", s.id());
            Ok(())
        }
        Some(Cmd::Install { service }) => {
            let Some((s, src)) = bastion_core::install::parse(&service) else {
                anyhow::bail!(
                    "unknown service '{service}' (one of: {})",
                    bastion_core::install::names().join(", ")
                );
            };
            println!("{}", s.install(&home, src)?);
            Ok(())
        }
        Some(Cmd::Daemon { action }) => {
            match action {
                DaemonCmd::Run => bastion_core::daemon::run(&home)?,
                DaemonCmd::Start => println!(
                    "background process running (pid {})",
                    bastion_core::daemon::start(&home)?
                ),
                DaemonCmd::Stop => {
                    bastion_core::daemon::stop(&home)?;
                    println!("stopped");
                }
                DaemonCmd::Install { system } => {
                    println!(
                        "{}",
                        bastion_core::daemon::install_unit(
                            &home,
                            system,
                            bastion_core::selfupdate::Priv::Tty
                        )?
                    )
                }
                DaemonCmd::Uninstall { system } => {
                    bastion_core::daemon::uninstall_unit(system)?;
                    println!("removed");
                }
                DaemonCmd::Status => match bastion_core::daemon::status(&home) {
                    Some(p) => println!("running (pid {p})"),
                    None => println!("stopped"),
                },
            }
            Ok(())
        }
        Some(Cmd::Update {
            check,
            pre,
            force,
            prereleases,
        }) => {
            if let Some(v) = prereleases {
                cfg.update.prereleases = match v.as_str() {
                    "on" | "true" | "yes" => true,
                    "off" | "false" | "no" => false,
                    _ => anyhow::bail!("--prereleases takes on or off"),
                };
                cfg.save(&home)?;
                println!(
                    "pre-releases are now {}",
                    if cfg.update.prereleases { "on" } else { "off" }
                );
            }
            let with_pre = pre || cfg.update.prereleases;
            let Some(u) = bastion_core::selfupdate::check(with_pre)? else {
                println!("no release published for this CPU yet");
                return Ok(());
            };
            println!(
                "installed {} · newest {}{}",
                u.current,
                u.tag,
                if with_pre {
                    " (pre-releases included)"
                } else {
                    ""
                }
            );
            if !u.newer && !force {
                println!("already up to date");
                return Ok(());
            }
            if check {
                if u.newer {
                    println!("update available: run `bastion update`");
                }
                return Ok(());
            }
            use bastion_core::selfupdate::{Access, Priv, access};
            let how = match access() {
                Access::Direct => Priv::Direct,
                Access::Passwordless => Priv::NoPrompt,
                Access::NeedsPassword => {
                    println!(
                        "Bastion is installed in a folder you cannot write; sudo will ask for your password."
                    );
                    Priv::Tty
                }
                Access::NoSudo => anyhow::bail!(
                    "Bastion's folder needs root and sudo is not installed: run this as root"
                ),
            };
            for w in bastion_core::procs::windows(&home) {
                println!(
                    "note: a Bastion window is still open (process {}): close it, it keeps running the old version",
                    w.pid
                );
            }
            println!("{}", bastion_core::selfupdate::apply(&home, &u, how)?);
            Ok(())
        }
        Some(Cmd::Ports { action }) => {
            if matches!(action, Some(PortsCmd::Sync)) {
                provision(&home, &mut cfg)?;
                let (ok, mut lines) = bastion_core::ports::sync(&home, &cfg);
                lines.extend(bastion_core::router::after_change(&home, &cfg));
                if bastion_core::daemon::has_work(&cfg) {
                    bastion_core::daemon::start(&home)?;
                }
                for l in &lines {
                    println!("{l}");
                }
                if lines.is_empty() {
                    println!("nothing to change");
                }
                if !ok {
                    std::process::exit(1);
                }
            }
            let d = bastion_core::ports::describe(&home, &cfg);
            if d.is_empty() {
                println!("no entries; add one on the Ports tab");
            }
            for l in d {
                println!("{l}");
            }
            Ok(())
        }
        Some(Cmd::Apps { action }) => {
            use bastion_core::apps;
            let mut failed = false;
            let mut each = |only: Option<String>, f: &dyn Fn(&apps::App) -> Result<String>| {
                for a in &cfg.containers.apps {
                    if only.as_ref().is_some_and(|n| *n != a.name) {
                        continue;
                    }
                    match f(a) {
                        Ok(m) => println!("{m}"),
                        Err(e) => {
                            failed = true;
                            println!("{}: {e:#}", a.name);
                        }
                    }
                }
            };
            match action {
                Some(AppsCmd::Update { name }) => {
                    if let Some(n) = &name
                        && !cfg.containers.apps.iter().any(|a| a.name == *n)
                    {
                        anyhow::bail!("no app called '{n}'");
                    }
                    each(name, &|a| apps::update(&cfg, a));
                }
                Some(AppsCmd::Apply) => each(None, &|a| apps::apply(&cfg, a)),
                None | Some(AppsCmd::List) => {
                    let s = apps::look(&cfg.containers.engine, true);
                    println!(
                        "{}",
                        if s.error.is_empty() {
                            &s.engine
                        } else {
                            &s.error
                        }
                    );
                    each(None, &|a| {
                        Ok(format!(
                            "{:<16} {:<30} {}",
                            a.name,
                            a.hostname,
                            match s.of(a) {
                                _ if !a.enabled => "off",
                                Some(c) => &c.status,
                                None => "no container",
                            }
                        ))
                    });
                }
            }
            if failed {
                std::process::exit(1);
            }
            Ok(())
        }
        Some(Cmd::Plugin { action }) => plugin_cmd(&home, cfg, action),
        Some(Cmd::Backup { action }) => {
            use bastion_core::backup::{self, Part};
            let folder = cfg.backup.folder(&home);
            match action {
                Some(BackupCmd::Now) => println!("{}", backup::run(&home, &cfg)?),
                Some(BackupCmd::On) => {
                    cfg.backup.auto = Some(true);
                    cfg.save(&home)?;
                    bastion_core::daemon::start(&home)?;
                    println!("every night at {}:00", cfg.backup.hour);
                }
                Some(BackupCmd::Off) => {
                    cfg.backup.auto = Some(false);
                    cfg.save(&home)?;
                    println!("off; the backups there are stay");
                }
                Some(BackupCmd::Devices) => {
                    let st = backup::load_state(&home);
                    if cfg.backup.remotes.is_empty() {
                        println!("none yet; add them in the dashboard: B, then o");
                    }
                    for r in &cfg.backup.remotes {
                        let s = st.remotes.get(&r.name).cloned().unwrap_or_default();
                        println!(
                            "{:<26} {}{}",
                            r.name,
                            r.place(),
                            if r.off { "  (off)" } else { "" }
                        );
                        println!(
                            "  {}",
                            match (s.last.as_str(), s.error.as_str()) {
                                ("", "") => "nothing there yet".into(),
                                (l, "") => format!("has {l}"),
                                (_, e) => format!("! {e}"),
                            }
                        );
                    }
                }
                Some(BackupCmd::Send { device }) => {
                    if let Some(d) = &device
                        && !cfg.backup.remotes.iter().any(|r| r.name == *d)
                    {
                        anyhow::bail!("there is no device called '{d}'");
                    }
                    println!("{}", backup::send_now(&home, &cfg, device.as_deref())?)
                }
                Some(BackupCmd::Fetch { device, file }) => match file {
                    Some(f) => {
                        let s = backup::fetch(&home, &cfg, &device, &f)?;
                        println!(
                            "got it. To bring it back: bastion backup restore {}",
                            s.name
                        );
                    }
                    None => {
                        let r = cfg.backup.remotes.iter().find(|r| r.name == device);
                        let Some(r) = r else {
                            anyhow::bail!("there is no device called '{device}'");
                        };
                        for f in r.list(&home)? {
                            let size = bastion_core::netinfo::human_bytes(f.size);
                            println!("{:<34} {size}", f.name);
                        }
                    }
                },
                Some(BackupCmd::Restore { backup, only }) => {
                    // a full path works on a new machine, too
                    let path = if backup.contains('/') {
                        std::fs::canonicalize(&backup)?
                    } else {
                        folder.join(&backup)
                    };
                    let set = path
                        .parent()
                        .map(backup::list)
                        .unwrap_or_default()
                        .into_iter()
                        .find(|s| s.path == path)
                        .ok_or_else(|| {
                            anyhow::anyhow!("{} is not a finished backup", path.display())
                        })?;
                    let want = match only {
                        None => set.info.parts.clone(),
                        Some(o) => {
                            vec![Part::ALL.into_iter().find(|p| p.id() == o).ok_or_else(|| {
                                anyhow::anyhow!(
                                    "--only takes settings, sites, cloud, git, apps or plugins"
                                )
                            })?]
                        }
                    };
                    println!("{}", backup::restore(&home, &set, &want)?);
                }
                None | Some(BackupCmd::List) => {
                    println!(
                        "every night: {}",
                        if cfg.backup.on() { "on" } else { "off" }
                    );
                    for s in backup::list(&folder) {
                        let what: Vec<&str> = s.info.parts.iter().map(|p| p.id()).collect();
                        println!(
                            "{}  {:<10} {}",
                            s.name,
                            bastion_core::netinfo::human_bytes(s.info.bytes),
                            what.join(" ")
                        );
                    }
                    for p in backup::problems(&home, &cfg) {
                        println!("! {p}");
                    }
                }
            }
            Ok(())
        }
        Some(Cmd::Router { action }) => {
            use bastion_core::router;
            let mut change = true;
            match &action {
                None | Some(RouterCmd::Status) => change = false,
                Some(RouterCmd::Sync) => {}
                Some(RouterCmd::On) => cfg.router.auto = Some(true),
                Some(RouterCmd::Off) => cfg.router.auto = Some(false),
                Some(RouterCmd::Skip { port } | RouterCmd::Unskip { port }) => {
                    let skip = matches!(action, Some(RouterCmd::Skip { .. }));
                    router::set_port(&mut cfg, &home, port, !skip)?;
                }
            }
            if change {
                cfg.save(&home)?;
            }
            let st = if change {
                router::sync(&home)?
            } else {
                router::look(&home)?
            };
            if cfg.router.on() {
                bastion_core::daemon::start(&home)?;
            }
            for l in router::describe(&home, &cfg, &st) {
                println!("{l}");
            }
            if change && !router::problems(&st, cfg.router.on()).is_empty() {
                std::process::exit(1);
            }
            Ok(())
        }
        Some(Cmd::Prove { host, value }) => {
            use bastion_core::proof;
            let domain = cfg
                .ddns
                .entries
                .first()
                .map(|e| e.host.clone())
                .unwrap_or_default();
            let host = proof::host(&host, &domain)?;
            println!(
                "{host}: {}",
                proof::add(&cfg, &host, &proof::value(&value)?)?
            );
            Ok(())
        }
        Some(Cmd::Tick) => {
            bastion_core::daemon::tick(&home);
            Ok(())
        }
        Some(Cmd::Cert { action }) => {
            let only = match &action {
                CertCmd::Issue { name } => name.clone(),
                _ => None,
            };
            let mut failed = false;
            let mut cfg = cfg;
            if let CertCmd::On { name } | CertCmd::Off { name } = &action {
                let Some(i) = cfg.certs.iter().position(|c| c.name == *name) else {
                    anyhow::bail!("no certificate called '{name}'");
                };
                let on = matches!(action, CertCmd::On { .. });
                bastion_core::acme::set_enabled(&mut cfg, i, on);
                bastion_core::auto::provision(&home, &cfg).apply(&mut cfg);
                cfg.save(&home)?;
                if matches!(Service::Rpxy.status(&home), Status::Running(_)) {
                    let (ok, lines) = bastion_core::ports::sync(&home, &cfg);
                    failed = !ok;
                    for l in lines {
                        println!("{l}");
                    }
                }
            }
            if let CertCmd::Issue { .. } = action {
                for c in cfg
                    .certs
                    .iter()
                    .filter(|c| only.as_ref().map_or(c.enabled, |n| *n == c.name))
                {
                    println!("{}: requesting from {}", c.name, c.ca);
                    let m = bastion_core::acme::issue_and_record(&home, &cfg, c, &mut |s| {
                        println!("  {s}")
                    });
                    if !m.ok {
                        failed = true;
                        println!("  FAILED: {}", m.message);
                    }
                }
            }
            let now = bastion_core::ddns::now();
            for c in &cfg.certs {
                if !c.enabled {
                    println!("{:<12} {:<40} off", c.name, c.domains.join(", "));
                    continue;
                }
                match bastion_core::acme::meta(&home, c) {
                    Some(m) if m.not_after > 0 => println!(
                        "{:<12} {:<40} expires in {} days{}{}",
                        c.name,
                        c.domains.join(", "),
                        m.not_after.saturating_sub(now) / 86400,
                        if c.ca == "letsencrypt-staging" {
                            "  (test certificate: browsers warn)"
                        } else {
                            ""
                        },
                        if m.ok {
                            String::new()
                        } else {
                            format!("  (last attempt failed: {})", m.message)
                        }
                    ),
                    Some(m) => println!(
                        "{:<12} {:<40} not issued: {}",
                        c.name,
                        c.domains.join(", "),
                        m.message
                    ),
                    None => println!(
                        "{:<12} {:<40} not requested yet",
                        c.name,
                        c.domains.join(", ")
                    ),
                }
            }
            if failed {
                std::process::exit(1);
            }
            Ok(())
        }
        Some(Cmd::Ddns { action }) => {
            match action {
                DdnsCmd::Update => {
                    let n = bastion_core::ddns::run_due(&home, &cfg, true);
                    println!("{n} entr{} updated", if n == 1 { "y" } else { "ies" });
                }
                DdnsCmd::Status => {}
            }
            let st = bastion_core::ddns::load_state(&home);
            for e in &cfg.ddns.entries {
                match st.get(&e.name) {
                    Some(s) => println!(
                        "{:<14} {:<28} {} {}",
                        e.name,
                        e.host,
                        if s.ok { "ok    " } else { "FAILED" },
                        if s.v6_note.is_empty() {
                            s.message.clone()
                        } else {
                            format!("{} · IPv6 {}", s.message, s.v6_note)
                        }
                    ),
                    None => println!("{:<14} {:<28} not run yet", e.name, e.host),
                }
            }
            Ok(())
        }
        Some(Cmd::Addon { action }) => {
            match action {
                AddonCmd::Add { name, command } => {
                    cfg.addons.retain(|a| a.name != name);
                    cfg.addons.push(Addon { name, command });
                    cfg.save(&home)?;
                }
                AddonCmd::Remove { name } => {
                    cfg.addons.retain(|a| a.name != name);
                    cfg.save(&home)?;
                }
                AddonCmd::List => {
                    for a in &cfg.addons {
                        println!("{:<12} {}", a.name, a.command);
                    }
                }
            }
            Ok(())
        }
    }
}

fn plugin_cmd(home: &Home, mut cfg: Config, action: Option<PluginCmd>) -> Result<()> {
    use bastion_core::{daemon, plugins};
    use std::io::{IsTerminal, Write};
    let root = bastion_core::selfupdate::uid() == 0;
    let known = |cfg: &Config, n: &str| -> Result<plugins::Installed> {
        cfg.plugins
            .get(n)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("no plugin called '{n}'"))
    };
    let show = |c: &plugins::Candidate| {
        let m = &c.manifest;
        println!("{} {} ({}): {}", m.name, m.version, c.kind.title(), m.about);
        println!(
            "{}",
            if c.kind == plugins::Kind::Native {
                "A native program: nothing holds it back. It says it wants to:"
            } else {
                "In a sandbox. It may:"
            }
        );
        if m.permissions.is_empty() {
            println!("  - nothing outside its own section");
        }
        for p in &m.permissions {
            match p.parse::<plugins::Perm>() {
                Ok(p) => {
                    let (words, big) = p.words(root);
                    println!("  {} {words}", if big { "!" } else { "-" });
                }
                Err(_) => println!("  ! {p}"),
            }
        }
    };
    let agree = |yes: bool| -> Result<()> {
        if yes {
            return Ok(());
        }
        if !std::io::stdin().is_terminal() {
            anyhow::bail!("add --yes to agree to this");
        }
        print!("Install it? [y/N] ");
        std::io::stdout().flush()?;
        let mut s = String::new();
        std::io::stdin().read_line(&mut s)?;
        if !s.trim().eq_ignore_ascii_case("y") {
            anyhow::bail!("nothing was installed");
        }
        Ok(())
    };
    let put = |cfg: &mut Config, c: &plugins::Candidate| -> Result<()> {
        let m = plugins::install(home, cfg, c)?;
        plugins::old_settings(home, cfg, &c.manifest.id);
        cfg.save(home)?;
        daemon::start(home)?;
        println!("{m}");
        Ok(())
    };
    match action {
        None | Some(PluginCmd::List) => {
            for p in &cfg.plugins.list {
                println!(
                    "{:<16} {:<10} {:<10} {:<4} {}",
                    p.name,
                    p.version,
                    p.kind.title(),
                    if p.enabled { "on" } else { "off" },
                    p.source
                );
            }
            for p in plugins::problems(home, &cfg) {
                println!("! {p}");
            }
        }
        Some(PluginCmd::Add { from, yes }) => {
            let from = if plugins::valid_id(&from) && !std::path::Path::new(&from).exists() {
                plugins::bucket::find(&cfg, &from)?
            } else {
                from
            };
            let c = plugins::fetch(home, &from)?;
            show(&c);
            if c.must_ask(&cfg) {
                agree(yes)?;
            }
            put(&mut cfg, &c)?;
        }
        Some(PluginCmd::Update { name, yes }) => {
            if let Some(n) = &name {
                known(&cfg, n)?;
            }
            for p in cfg.plugins.list.clone() {
                if name.as_ref().is_some_and(|n| *n != p.name) {
                    continue;
                }
                let c = plugins::fetch(home, &p.source)?;
                if c.manifest.id != p.name {
                    anyhow::bail!("{} is now another plugin", p.source);
                }
                if c.sha256 == p.sha256 && p.bytes(home).is_ok() {
                    println!("{} {} is the newest", p.name, p.version);
                    continue;
                }
                if c.must_ask(&cfg) {
                    show(&c);
                    agree(yes)?;
                }
                put(&mut cfg, &c)?;
            }
        }
        Some(PluginCmd::Remove { name, data }) => {
            known(&cfg, &name)?;
            plugins::uninstall(home, &name, data)?;
            println!("{name} removed");
        }
        Some(PluginCmd::On { name }) => {
            println!("{}", plugins::switch(home, &name, true)?);
            daemon::start(home)?;
        }
        Some(PluginCmd::Off { name }) => println!("{}", plugins::switch(home, &name, false)?),
        Some(PluginCmd::Set { name, key, value }) => {
            let m = known(&cfg, &name)?.manifest(home)?;
            if !m.settings.iter().any(|s| s.key == key) {
                let all: Vec<&str> = m.settings.iter().map(|s| s.key.as_str()).collect();
                anyhow::bail!("{name} has these settings: {}", all.join(", "));
            }
            if let Some(p) = cfg.plugins.list.iter_mut().find(|p| p.name == name) {
                p.settings.insert(key, value);
            }
            cfg.save(home)?;
        }
        Some(PluginCmd::Log { name }) => {
            known(&cfg, &name)?;
            for l in plugins::tail(home, &name, 200) {
                println!("{l}");
            }
        }
        Some(PluginCmd::Bucket { action }) => {
            use plugins::bucket;
            match action {
                None | Some(BucketCmd::List) => {
                    let (offers, bad) = bucket::offers(&cfg);
                    for b in bucket::all(&cfg) {
                        println!("{b}");
                        for o in offers.iter().filter(|o| o.bucket == b) {
                            let e = &o.entry;
                            println!(
                                "  {:<16} {:<10} {:<10} {}",
                                e.id,
                                e.version,
                                e.file().map_or("not here", |f| f.0.title()),
                                e.about
                            );
                        }
                    }
                    for b in bad {
                        println!("! {b}");
                    }
                }
                Some(BucketCmd::Add { bucket: b }) => {
                    let b = bucket::tidy(&b)?;
                    let l = bucket::load(&b)?;
                    if !cfg.plugins.buckets.contains(&b) {
                        cfg.plugins.buckets.push(b.clone());
                        cfg.save(home)?;
                    }
                    println!("{b} added, with {} plugins", l.plugins.len());
                }
                Some(BucketCmd::Remove { bucket: b }) => {
                    let b = bucket::tidy(&b)?;
                    let had = cfg.plugins.buckets.len();
                    cfg.plugins.buckets.retain(|x| *x != b);
                    if had == cfg.plugins.buckets.len() {
                        anyhow::bail!("there is no bucket '{b}'");
                    }
                    cfg.save(home)?;
                    println!("{b} removed");
                }
                Some(BucketCmd::Make { url, list, files }) => {
                    for l in bucket::make(&list, &url, &files)? {
                        println!("{l}");
                    }
                }
            }
        }
        Some(PluginCmd::New { folder }) => println!("{}", plugins::scaffold(&folder)?),
        Some(PluginCmd::Check { file }) => {
            let c = plugins::fetch(home, &file)?;
            show(&c);
            // in a place of its own, and without what would change this machine's setup
            let tmp = Home {
                root: home.root.join("build").join("plugin-check"),
            };
            let _ = std::fs::remove_dir_all(&tmp.root);
            tmp.ensure()?;
            let r = (|| -> Result<()> {
                let mut one = Config::default();
                plugins::install(&tmp, &mut one, &c)?;
                let mut p = one.plugins.list.remove(0);
                p.permissions.retain(|p| {
                    p != "service" && p != "publish" && p != "open" && !p.starts_with("write:")
                });
                let (screen, _wishes) = std::sync::mpsc::channel();
                let (mut g, _) = plugins::live::Guest::load(
                    &tmp,
                    &p,
                    Default::default(),
                    Some(screen),
                    Default::default(),
                )?;
                use bastion_plugin::proto::{Event, Ui};
                g.handle(&Event::Start)?;
                let v = g.handle(&Event::View {
                    ui: Ui {
                        width: 100,
                        height: 30,
                        ..Default::default()
                    },
                })?;
                println!("\n{}", serde_json::to_string_pretty(&v)?);
                for l in plugins::tail(&tmp, &p.name, 50) {
                    println!("log: {l}");
                }
                Ok(())
            })();
            let _ = std::fs::remove_dir_all(&tmp.root);
            r?;
        }
    }
    Ok(())
}

fn setup(home: Option<&std::path::Path>, remove: bool) -> Result<()> {
    use bastion_core::{account, selfupdate::Priv};
    if remove {
        println!("{}", account::remove(Priv::Tty)?);
        return Ok(());
    }
    // again = repair
    if account::load().is_none() {
        account::possible(&Home::discover(home))?;
    }
    let me = account::person();
    println!("{}", account::install(me.as_deref(), Priv::Tty)?);
    match me {
        Some(m) => println!("{m} may open it: type bastion"),
        None => println!("let someone open it: bastion access add NAME"),
    }
    Ok(())
}

fn access(action: Option<&AccessCmd>) -> Result<()> {
    use bastion_core::{account, selfupdate::Priv};
    match action {
        None | Some(AccessCmd::List) => {
            if account::load().is_none() {
                anyhow::bail!("Bastion has no account of its own here yet: bastion setup");
            }
            account::members().iter().for_each(|m| println!("{m}"));
        }
        Some(AccessCmd::Add { user }) => println!("{}", account::allow(user, true, Priv::Tty)?),
        Some(AccessCmd::Remove { user }) => {
            println!("{}", account::allow(user, false, Priv::Tty)?)
        }
    }
    Ok(())
}

fn run_tui(home: Home, cfg: Config, new: bool) -> Result<()> {
    let mut terminal = ratatui::init();
    let _ = execute!(std::io::stdout(), EnableBracketedPaste);
    // restore the terminal even on panic
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |i| {
        let _ = execute!(std::io::stdout(), DisableBracketedPaste);
        ratatui::restore();
        hook(i);
    }));
    let theme_err = theme::apply(&cfg.ui.theme, &cfg.ui.colors).err();
    let mut app = app::App::new(home, cfg);
    if let Some(e) = theme_err {
        app.say(e, false);
    }
    if new {
        account::first(&mut app);
    }
    let res = (|| -> Result<()> {
        while !app.quit {
            app.tick();
            terminal.draw(|f| app.draw(f))?;
            // a plugin answers from its own thread: show it soon
            let wait = if plugins::waiting(&app) { 15 } else { 100 };
            if event::poll(Duration::from_millis(wait))? {
                match event::read()? {
                    Event::Key(k) => app.key(k),
                    Event::Paste(s) => app.paste(&s),
                    _ => {}
                }
            }
        }
        Ok(())
    })();
    let _ = execute!(std::io::stdout(), DisableBracketedPaste);
    ratatui::restore();
    let again = app.reopen;
    // ends what runs in its terminals
    drop(app);
    res?;
    if again {
        if bastion_core::helper::active() {
            // the command that opened this one does it, as its owner
            std::process::exit(bastion_core::account::AGAIN);
        }
        use std::os::unix::process::CommandExt;
        let e = std::process::Command::new(bastion_core::selfupdate::own_exe()?)
            .args(std::env::args_os().skip(1))
            .exec();
        anyhow::bail!("could not open the new Bastion: {e}");
    }
    Ok(())
}
