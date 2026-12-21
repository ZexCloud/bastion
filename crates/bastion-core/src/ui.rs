//! Look and feel settings that live in bastion.toml.

use crate::netinfo::Family;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct IfaceView {
    #[serde(default)]
    pub hide_loopback: bool,
    /// br-*, docker0, virbr*
    #[serde(default)]
    pub hide_bridges: bool,
    #[serde(default)]
    pub hide_veth: bool,
    #[serde(default)]
    pub hide_down: bool,
    /// Extra filter in `grep` syntax, applied to `ip -br a` style lines.
    #[serde(default)]
    pub grep: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PortView {
    #[serde(default)]
    pub family: Family,
    #[serde(default)]
    pub exposed_only: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UiConfig {
    /// Name of a preset theme (see the TUI's theme picker).
    pub theme: String,
    /// Colour overrides on top of the preset: `accent = "#66d9e8"`.
    #[serde(default)]
    pub colors: BTreeMap<String, String>,
    #[serde(default)]
    pub interfaces: IfaceView,
    #[serde(default)]
    pub ports: PortView,
    /// Sidebar: one combined memory bar instead of RAM / zram / swap separately.
    #[serde(default)]
    pub mem_combined: bool,
    /// the guide has been closed once, so it no longer opens by itself
    #[serde(default)]
    pub seen_guide: bool,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            theme: "dark".into(),
            seen_guide: false,
            colors: BTreeMap::new(),
            interfaces: IfaceView::default(),
            ports: PortView::default(),
            mem_combined: false,
        }
    }
}
