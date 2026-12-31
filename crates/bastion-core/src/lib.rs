//! bastion-core: everything the Bastion dashboard knows how to do, with no UI.
//!
//! Each "goal" (networking, mail, files, git, containers...) lives in its own
//! module so it can be used, tested and shipped independently of the others.
//! The TUI is only a client of this crate, and so is the headless CLI.

pub mod account;
pub mod acme;
pub mod apps;
pub mod auto;
pub mod backup;
pub mod check;
pub mod config;
pub mod daemon;
pub mod ddns;
pub mod dns;
pub mod dnsprov;
pub mod engine;
pub mod files;
pub mod filter;
pub mod girust;
pub mod groups;
pub mod helper;
pub mod homedns;
pub mod http;
pub mod install;
pub mod l4;
pub mod mailout;
pub mod nameserver;
pub mod netinfo;
pub mod paths;
pub mod plugins;
pub mod ports;
pub mod procs;
pub mod proof;
pub mod proxy;
pub mod records;
pub mod remote;
pub mod restart;
pub mod router;
pub mod selfupdate;
pub mod service;
pub mod sites;
pub mod stalwart;
pub mod sysinfo;
pub mod tunnels;
pub mod ui;
pub mod wg;

pub use config::Config;
pub use paths::Home;
