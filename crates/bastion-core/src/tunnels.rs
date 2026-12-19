//! Finding VPN tunnels that were not created by Bastion: Tailscale, NetBird, plain `wg`
//! interfaces, ZeroTier, Nebula and the commercial WireGuard-based VPNs. Read-only: we look at
//! `/sys/class/net` and the process list, and point at the vendor's own CLI for details.

use crate::netinfo::Iface;
use std::path::PathBuf;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tunnel {
    /// Empty when the daemon runs in userspace-networking mode and made no interface.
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
    /// mesh VPNs stay interesting when their daemon runs but has made no interface (userspace mode)
    mesh: bool,
}

const VENDORS: &[Vendor] = &[
    Vendor {
        name: "Tailscale",
        prefixes: &["tailscale"],
        daemon: Some("tailscaled"),
        cli: &["tailscale", "status"],
        mesh: true,
    },
    Vendor {
        name: "NetBird",
        prefixes: &["wt", "netbird"],
        daemon: Some("netbird"),
        cli: &["netbird", "status", "-d"],
        mesh: true,
    },
    Vendor {
        name: "ZeroTier",
        prefixes: &["zt"],
        daemon: Some("zerotier-one"),
        cli: &["zerotier-cli", "listnetworks"],
        mesh: true,
    },
    Vendor {
        name: "Nebula",
        prefixes: &["nebula"],
        daemon: Some("nebula"),
        cli: &[],
        mesh: false,
    },
    Vendor {
        name: "Mullvad",
        prefixes: &["wg-mullvad", "wg0-mullvad"],
        daemon: Some("mullvad-daemon"),
        cli: &["mullvad", "status"],
        mesh: false,
    },
    Vendor {
        name: "NordVPN",
        prefixes: &["nordlynx"],
        daemon: Some("nordvpnd"),
        cli: &["nordvpn", "status"],
        mesh: false,
    },
    Vendor {
        name: "Proton VPN",
        prefixes: &["proton", "pvpn"],
        daemon: None,
        cli: &[],
        mesh: false,
    },
    Vendor {
        name: "Cloudflare WARP",
        prefixes: &["cloudflare-warp", "CloudflareWARP"],
        daemon: Some("warp-svc"),
        cli: &["warp-cli", "status"],
        mesh: false,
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

fn is_cgnat(addr: &str) -> bool {
    // 100.64.0.0/10 is what Tailscale and NetBird hand out
    let ip = addr.split('/').next().unwrap_or("");
    let o: Vec<u8> = ip.split('.').filter_map(|x| x.parse().ok()).collect();
    o.len() == 4 && o[0] == 100 && (64..=127).contains(&o[1])
}

/// Who owns this interface? Name first, then "a tunnel device with a 100.64/10 address while a known
/// daemon runs" (custom interface names), then "any kernel WireGuard device".
fn classify(
    name: &str,
    kernel: bool,
    tun: bool,
    addrs: &[String],
    procs: &[String],
) -> Option<(&'static str, Option<&'static Vendor>)> {
    if let Some(v) = vendor_for(name) {
        return Some((v.name, Some(v)));
    }
    if (kernel || tun) && addrs.iter().any(|a| is_cgnat(a)) {
        for v in VENDORS.iter().filter(|v| v.mesh) {
            if v.daemon.is_some_and(|d| procs.iter().any(|p| p == d)) {
                return Some((v.name, Some(v)));
            }
        }
        return Some(("Overlay VPN", None));
    }
    if kernel || (tun && name.starts_with("wg")) {
        return Some(("WireGuard", None));
    }
    None
}

fn status_cmd_for(cli: &[&str], kernel: bool, iface: &str) -> Option<Vec<String>> {
    if !cli.is_empty() && have(cli[0]) {
        Some(cli.iter().map(|s| s.to_string()).collect())
    } else if kernel && have("wg") {
        Some(vec!["wg".into(), "show".into(), iface.into()])
    } else {
        None
    }
}

/// Tunnels on this machine that Bastion does not manage itself (`managed` = its own interface names).
pub fn detect(ifaces: &[Iface], managed: &[String]) -> Vec<Tunnel> {
    let procs = process_names();
    let mut out: Vec<Tunnel> = vec![];
    for i in ifaces {
        if i.name == "lo" || managed.contains(&i.name) {
            continue;
        }
        let kernel = is_kernel_wireguard(&i.name);
        let Some((name, v)) = classify(&i.name, kernel, is_tun(&i.name), &i.addrs, &procs) else {
            continue;
        };
        out.push(Tunnel {
            iface: i.name.clone(),
            vendor: name,
            kernel_wireguard: kernel,
            daemon: v
                .and_then(|v| v.daemon)
                .map(|d| procs.iter().any(|p| p == d)),
            status_cmd: status_cmd_for(v.map_or(&[][..], |v| v.cli), kernel, &i.name),
        });
    }
    // a mesh daemon that is running without any interface: userspace networking mode
    for v in VENDORS.iter().filter(|v| v.mesh) {
        let running = v.daemon.is_some_and(|d| procs.iter().any(|p| p == d));
        if running && !out.iter().any(|t| t.vendor == v.name) {
            out.push(Tunnel {
                iface: String::new(),
                vendor: v.name,
                kernel_wireguard: false,
                daemon: Some(true),
                status_cmd: status_cmd_for(v.cli, false, ""),
            });
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    fn procs(p: &[&str]) -> Vec<String> {
        p.iter().map(|s| s.to_string()).collect()
    }
    #[test]
    fn names_daemons_and_addresses_all_lead_to_the_right_vpn() {
        let a = |s: &str| vec![s.to_string()];
        // the standard names
        assert_eq!(
            classify("tailscale0", false, true, &a("100.101.1.1/32"), &[])
                .unwrap()
                .0,
            "Tailscale"
        );
        assert_eq!(
            classify("wt0", true, false, &a("100.64.40.55/16"), &[])
                .unwrap()
                .0,
            "NetBird"
        );
        assert_eq!(
            classify("zt5u4abc", false, true, &[], &[]).unwrap().0,
            "ZeroTier"
        );
        // a custom Tailscale interface name is found through its daemon + 100.x address
        let p = procs(&["tailscaled", "bash"]);
        assert_eq!(
            classify("ts-home", false, true, &a("100.101.1.1/32"), &p)
                .unwrap()
                .0,
            "Tailscale"
        );
        // unknown overlay with a 100.64/10 address and no known daemon
        assert_eq!(
            classify("mesh0", false, true, &a("100.70.0.2/10"), &[])
                .unwrap()
                .0,
            "Overlay VPN"
        );
        // plain kernel WireGuard
        assert_eq!(
            classify("wg0", true, false, &a("10.0.0.2/24"), &[])
                .unwrap()
                .0,
            "WireGuard"
        );
        // ordinary interfaces, including carrier-grade NAT on a real NIC, are not tunnels
        assert!(classify("eth0", false, false, &a("100.80.1.1/22"), &[]).is_none());
        assert!(classify("enp2s0", false, false, &a("192.168.1.2/24"), &[]).is_none());
        assert!(
            !is_cgnat("100.128.0.1/8") && !is_cgnat("100.63.0.1/8") && is_cgnat("100.127.255.1/10")
        );
    }
}
