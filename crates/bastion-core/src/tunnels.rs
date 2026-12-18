//! Finding VPN tunnels that were not created by Bastion: Tailscale, NetBird, plain `wg`
//! interfaces, ZeroTier, Nebula and the commercial WireGuard-based VPNs. Read-only: we look at
//! `/sys/class/net` and the process list, and point at the vendor's own CLI for details.

use crate::netinfo::Iface;
use std::path::PathBuf;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tunnel {
    pub iface: String,
    /// "Tailscale", "NetBird", "WireGuard", ...
    pub vendor: &'static str,
    /// Kernel WireGuard device (peers visible with `wg show`) or a userspace TUN device.
    pub kernel_wireguard: bool,
    /// Is the vendor's daemon running?
    pub daemon: Option<bool>,
    /// The vendor CLI command that shows peers and status, if installed.
    pub status_cmd: Option<Vec<String>>,
}

struct Vendor {
    name: &'static str,
    /// interface name prefixes
    prefixes: &'static [&'static str],
    daemon: Option<&'static str>,
    cli: &'static [&'static str],
}

const VENDORS: &[Vendor] = &[
    Vendor {
        name: "Tailscale",
        prefixes: &["tailscale"],
        daemon: Some("tailscaled"),
        cli: &["tailscale", "status"],
    },
    Vendor {
        name: "NetBird",
        prefixes: &["wt", "netbird"],
        daemon: Some("netbird"),
        cli: &["netbird", "status", "-d"],
    },
    Vendor {
        name: "ZeroTier",
        prefixes: &["zt"],
        daemon: Some("zerotier-one"),
        cli: &["zerotier-cli", "listnetworks"],
    },
    Vendor {
        name: "Nebula",
        prefixes: &["nebula"],
        daemon: Some("nebula"),
        cli: &[],
    },
    Vendor {
        name: "Mullvad",
        prefixes: &["wg-mullvad", "wg0-mullvad"],
        daemon: Some("mullvad-daemon"),
        cli: &["mullvad", "status"],
    },
    Vendor {
        name: "NordVPN",
        prefixes: &["nordlynx"],
        daemon: Some("nordvpnd"),
        cli: &["nordvpn", "status"],
    },
    Vendor {
        name: "Proton VPN",
        prefixes: &["proton", "pvpn"],
        daemon: None,
        cli: &[],
    },
    Vendor {
        name: "Cloudflare WARP",
        prefixes: &["cloudflare-warp", "CloudflareWARP"],
        daemon: Some("warp-svc"),
        cli: &["warp-cli", "status"],
    },
];

fn is_kernel_wireguard(name: &str) -> bool {
    std::fs::read_to_string(format!("/sys/class/net/{name}/uevent"))
        .is_ok_and(|s| s.lines().any(|l| l.trim() == "DEVTYPE=wireguard"))
}

fn is_tun(name: &str) -> bool {
    std::path::Path::new(&format!("/sys/class/net/{name}/tun_flags")).exists()
}

fn have(tool: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|p| {
        std::env::split_paths(&p)
            .map(|d| d.join(tool))
            .any(|p: PathBuf| p.is_file())
    })
}

fn process_names() -> Vec<String> {
    let mut v = vec![];
    if let Ok(rd) = std::fs::read_dir("/proc") {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(c) = std::fs::read_to_string(format!("/proc/{n}/comm")) {
                    v.push(c.trim().to_string());
                }
            }
        }
    }
    v
}

fn vendor_for(name: &str) -> Option<&'static Vendor> {
    VENDORS
        .iter()
        .find(|v| v.prefixes.iter().any(|p| name.starts_with(p)))
}

/// Tunnels on this machine that Bastion does not manage itself (`managed` = its own interface names).
pub fn detect(ifaces: &[Iface], managed: &[String]) -> Vec<Tunnel> {
    let procs = process_names();
    let mut out = vec![];
    for i in ifaces {
        if i.name == "lo" || managed.contains(&i.name) {
            continue;
        }
        let kernel = is_kernel_wireguard(&i.name);
        let vendor = vendor_for(&i.name);
        // anything else: a plain wg* name, or a kernel WireGuard device we do not recognise
        if vendor.is_none() && !kernel && !(is_tun(&i.name) && i.name.starts_with("wg")) {
            continue;
        }
        let (name, daemon, cli) = match vendor {
            Some(v) => (v.name, v.daemon, v.cli),
            None => ("WireGuard", None, &[][..]),
        };
        let status_cmd = if !cli.is_empty() && have(cli[0]) {
            Some(cli.iter().map(|s| s.to_string()).collect())
        } else if kernel && have("wg") {
            Some(vec!["wg".into(), "show".into(), i.name.clone()])
        } else {
            None
        };
        out.push(Tunnel {
            iface: i.name.clone(),
            vendor: name,
            kernel_wireguard: kernel,
            daemon: daemon.map(|d| procs.iter().any(|p| p == d)),
            status_cmd,
        });
    }
    out
}

/// Run the tunnel's status command (a few seconds at most) and return its text.
pub fn status_text(t: &Tunnel) -> String {
    let Some(cmd) = &t.status_cmd else {
        return format!(
            "No status command for {} is installed.\n(Kernel details need the `wg` tool and root.)",
            t.vendor
        );
    };
    let out = std::process::Command::new(&cmd[0])
        .args(&cmd[1..])
        .stdin(std::process::Stdio::null())
        .output();
    match out {
        Ok(o) => {
            let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
            s.push_str(&String::from_utf8_lossy(&o.stderr));
            let s = crate::service::strip_ansi(s.trim());
            if s.is_empty() {
                format!("`{}` printed nothing (permissions?)", cmd.join(" "))
            } else {
                format!("$ {}\n{s}", cmd.join(" "))
            }
        }
        Err(e) => format!("could not run {}: {e}", cmd.join(" ")),
    }
}
