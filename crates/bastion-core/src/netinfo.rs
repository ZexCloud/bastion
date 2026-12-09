//! Read-only view of the machine's network state, straight from /proc and
//! /sys. No external tools.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Debug)]
pub struct Iface {
    pub name: String,
    pub up: bool,
    pub mac: String,
    pub mtu: u32,
    pub addrs: Vec<String>,
    pub rx: u64,
    pub tx: u64,
}

fn read(p: String) -> String {
    std::fs::read_to_string(p)
        .unwrap_or_default()
        .trim()
        .to_string()
}

pub fn interfaces() -> Vec<Iface> {
    let mut addrs: HashMap<String, Vec<String>> = HashMap::new();
    if let Ok(list) = nix::ifaddrs::getifaddrs() {
        for a in list {
            let Some(addr) = a.address else { continue };
            let ip = if let Some(v4) = addr.as_sockaddr_in() {
                IpAddr::V4(v4.ip())
            } else if let Some(v6) = addr.as_sockaddr_in6() {
                IpAddr::V6(v6.ip())
            } else {
                continue;
            };
            let prefix = a.netmask.and_then(|m| {
                if let Some(v4) = m.as_sockaddr_in() {
                    Some(u32::from(v4.ip()).count_ones())
                } else {
                    m.as_sockaddr_in6()
                        .map(|v6| u128::from(v6.ip()).count_ones())
                }
            });
            if let IpAddr::V6(v6) = ip {
                if v6.segments()[0] & 0xffc0 == 0xfe80 {
                    continue;
                }
            }
            addrs
                .entry(a.interface_name)
                .or_default()
                .push(match prefix {
                    Some(p) => format!("{ip}/{p}"),
                    None => ip.to_string(),
                });
        }
    }
    let mut out = vec![];
    let Ok(rd) = std::fs::read_dir("/sys/class/net") else {
        return out;
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let b = format!("/sys/class/net/{name}");
        let state = read(format!("{b}/operstate"));
        out.push(Iface {
            up: state == "up" || state == "unknown",
            mac: read(format!("{b}/address")),
            mtu: read(format!("{b}/mtu")).parse().unwrap_or(0),
            rx: read(format!("{b}/statistics/rx_bytes"))
                .parse()
                .unwrap_or(0),
            tx: read(format!("{b}/statistics/tx_bytes"))
                .parse()
                .unwrap_or(0),
            addrs: addrs.remove(&name).unwrap_or_default(),
            name,
        });
    }
    out.sort_by(|a, b| {
        (a.name == "lo")
            .cmp(&(b.name == "lo"))
            .then(a.name.cmp(&b.name))
    });
    out
}

#[derive(Clone, Debug)]
pub struct Listener {
    pub proto: &'static str,
    pub addr: IpAddr,
    pub port: u16,
    pub process: String,
}

fn parse_addr(s: &str) -> Option<(IpAddr, u16)> {
    let (a, p) = s.split_once(':')?;
    let port = u16::from_str_radix(p, 16).ok()?;
    let ip = match a.len() {
        8 => IpAddr::V4(Ipv4Addr::from(
            u32::from_str_radix(a, 16).ok()?.swap_bytes(),
        )),
        32 => {
            let mut b = [0u8; 16];
            for i in 0..4 {
                let w = u32::from_str_radix(&a[i * 8..i * 8 + 8], 16)
                    .ok()?
                    .swap_bytes();
                b[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
            }
            IpAddr::V6(Ipv6Addr::from(b))
        }
        _ => return None,
    };
    Some((ip, port))
}

fn socket_owners() -> HashMap<u64, String> {
    let mut m = HashMap::new();
    let Ok(rd) = std::fs::read_dir("/proc") else {
        return m;
    };
    for e in rd.flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if !n.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(fds) = std::fs::read_dir(format!("/proc/{n}/fd")) else {
            continue;
        };
        let comm = read(format!("/proc/{n}/comm"));
        for fd in fds.flatten() {
            if let Ok(t) = std::fs::read_link(fd.path()) {
                if let Some(i) = t
                    .to_string_lossy()
                    .strip_prefix("socket:[")
                    .and_then(|s| s.strip_suffix(']'))
                    .and_then(|s| s.parse().ok())
                {
                    m.insert(i, comm.clone());
                }
            }
        }
    }
    m
}

/// Everything accepting connections or bound on UDP. Process names are only
/// visible for processes you may inspect (run as root to see all).
pub fn listeners() -> Vec<Listener> {
    let owners = socket_owners();
    let mut out = vec![];
    for (file, proto, want) in [
        ("tcp", "tcp", "0A"),
        ("tcp6", "tcp", "0A"),
        ("udp", "udp", "07"),
        ("udp6", "udp", "07"),
    ] {
        let s = std::fs::read_to_string(format!("/proc/net/{file}")).unwrap_or_default();
        for l in s.lines().skip(1) {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 10 || f[3] != want {
                continue;
            }
            let Some((addr, port)) = parse_addr(f[1]) else {
                continue;
            };
            let inode: u64 = f[9].parse().unwrap_or(0);
            out.push(Listener {
                proto,
                addr,
                port,
                process: owners.get(&inode).cloned().unwrap_or_default(),
            });
        }
    }
    out.sort_by_key(|l| (l.port, l.proto));
    out.dedup_by(|a, b| a.port == b.port && a.proto == b.proto && a.addr == b.addr);
    out
}

pub fn human_bytes(n: u64) -> String {
    const U: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < 4 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", U[i])
    }
}
