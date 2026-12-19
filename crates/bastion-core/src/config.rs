use crate::ddns::DdnsConfig;
use crate::dnsprov::Account;
use crate::girust::GirustConfig;
use crate::nameserver::NsConfig;
use crate::ui::UiConfig;
use crate::{
    dns::DnsConfig,
    l4::L4Config,
    paths::{Home, write_private},
    proxy::ProxyConfig,
    wg::WgConfig,
};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// A command that shows up as a tab in the embedded terminal (e.g. `btop`, `lazygit`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Addon {
    pub name: String,
    pub command: String,
}

/// The single source of truth. Everything else (rpxy configs, wg-quick files,
/// resolver files) is generated from this.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub proxy: ProxyConfig,
    #[serde(default)]
    pub l4: L4Config,
    #[serde(default)]
    pub wireguard: WgConfig,
    #[serde(default)]
    pub dns: DnsConfig,
    #[serde(default)]
    pub nameserver: NsConfig,
    #[serde(default)]
    pub girust: GirustConfig,
    #[serde(default)]
    pub ui: UiConfig,
    /// Accounts at DNS providers, shared by dynamic DNS and DNS-01 certificates.
    #[serde(default)]
    pub dns_accounts: Vec<Account>,
    #[serde(default)]
    pub ddns: DdnsConfig,
    /// Certificates obtained through ACME DNS-01.
    #[serde(default)]
    pub certs: Vec<crate::acme::CertEntry>,
    #[serde(default, rename = "addon")]
    pub addons: Vec<Addon>,
}

impl Config {
    pub fn load(home: &Home) -> Result<Self> {
        let p = home.config_file();
        if !p.exists() {
            return Ok(Config::default());
        }
        let s = std::fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?;
        toml::from_str(&s).with_context(|| format!("parsing {}", p.display()))
    }

    /// Saved 0600 because it contains WireGuard private keys.
    pub fn save(&self, home: &Home) -> Result<()> {
        home.ensure()?;
        write_private(&home.config_file(), &toml::to_string_pretty(self)?)
    }
}
