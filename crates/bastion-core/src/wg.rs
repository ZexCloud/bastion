//! WireGuard management: key generation (pure Rust), wg-quick config
//! rendering, automatic client provisioning and QR codes.
//! Bringing an interface up/down uses the kernel via `wg-quick` for now; a
//! pure-Rust userspace backend (boringtun) is on the roadmap.

use crate::paths::{Home, write_private};
use anyhow::{Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::net::Ipv4Addr;
use x25519_dalek::{PublicKey, StaticSecret};

pub fn gen_keypair() -> (String, String) {
    let sk = StaticSecret::random();
    let pk = PublicKey::from(&sk);
    (B64.encode(sk.to_bytes()), B64.encode(pk.as_bytes()))
}

pub fn gen_psk() -> String {
    B64.encode(StaticSecret::random().to_bytes())
}

pub fn public_from_private(private: &str) -> Result<String> {
    let raw = B64.decode(private.trim())?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| anyhow::anyhow!("private key must be 32 bytes"))?;
    Ok(B64.encode(PublicKey::from(&StaticSecret::from(arr)).as_bytes()))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Peer {
    pub name: String,
    pub public_key: String,
    #[serde(default)]
    pub preshared_key: String,
    /// Address(es) the peer is allowed to use, e.g. `10.8.0.2/32`.
    pub allowed_ips: String,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub keepalive: u16,
    /// Only set for peers Bastion generated a client config for.
    #[serde(default)]
    pub client_private_key: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Interface {
    pub name: String,
    /// Server address in CIDR form, e.g. `10.8.0.1/24`.
    pub address: String,
    pub listen_port: u16,
    pub private_key: String,
    /// Public `host:port` that clients should dial.
    #[serde(default)]
    pub public_endpoint: String,
    /// DNS handed to generated clients.
    #[serde(default)]
    pub client_dns: String,
    /// Route all client traffic (full tunnel) vs only the VPN subnet.
    #[serde(default)]
    pub full_tunnel: bool,
    /// label that ties things together, see `groups`
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub group: String,
    #[serde(default)]
    pub peers: Vec<Peer>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct WgConfig {
    #[serde(default)]
    pub interfaces: Vec<Interface>,
}

impl Interface {
    pub fn new(name: &str, address: &str, port: u16, endpoint: &str) -> Self {
        let (private_key, _) = gen_keypair();
        Interface {
            name: name.into(),
            address: address.into(),
            listen_port: port,
            private_key,
            public_endpoint: endpoint.into(),
            client_dns: "1.1.1.1".into(),
            full_tunnel: true,
            group: String::new(),
            peers: vec![],
        }
    }

    pub fn public_key(&self) -> String {
        public_from_private(&self.private_key).unwrap_or_default()
    }

    fn network(&self) -> Result<(Ipv4Addr, u8)> {
        let (a, p) = self
            .address
            .split_once('/')
            .ok_or_else(|| anyhow::anyhow!("address needs /prefix"))?;
        Ok((a.trim().parse()?, p.trim().parse()?))
    }

    /// Next free host address in the interface subnet.
    pub fn next_free_ip(&self) -> Result<Ipv4Addr> {
        let (me, prefix) = self.network()?;
        if prefix >= 31 {
            bail!("subnet too small");
        }
        let mask = u32::MAX << (32 - prefix);
        let net = u32::from(me) & mask;
        let used: std::collections::HashSet<u32> = self
            .peers
            .iter()
            .filter_map(|p| {
                p.allowed_ips
                    .split('/')
                    .next()?
                    .trim()
                    .parse::<Ipv4Addr>()
                    .ok()
            })
            .map(u32::from)
            .chain([u32::from(me)])
            .collect();
        let last = net | !mask;
        for ip in (net + 1)..last {
            if !used.contains(&ip) {
                return Ok(Ipv4Addr::from(ip));
            }
        }
        bail!("no free addresses left in {}", self.address)
    }

    /// Create a peer with fresh keys and return the ready-to-import client config.
    pub fn add_client(&mut self, name: &str) -> Result<String> {
        let ip = self.next_free_ip()?;
        let (client_priv, client_pub) = gen_keypair();
        let psk = gen_psk();
        self.peers.push(Peer {
            name: name.into(),
            public_key: client_pub,
            preshared_key: psk,
            allowed_ips: format!("{ip}/32"),
            endpoint: String::new(),
            keepalive: 0,
            client_private_key: client_priv,
        });
        self.client_config(self.peers.len() - 1)
    }

    pub fn client_config(&self, idx: usize) -> Result<String> {
        let p = &self.peers[idx];
        if p.client_private_key.is_empty() {
            bail!(
                "{} was added with an external key; no client config available",
                p.name
            );
        }
        let (_, prefix) = self.network()?;
        let ip = p.allowed_ips.split('/').next().unwrap_or("");
        let mut o = String::new();
        let _ = writeln!(
            o,
            "[Interface]\nPrivateKey = {}\nAddress = {ip}/{prefix}",
            p.client_private_key
        );
        if !self.client_dns.trim().is_empty() {
            let _ = writeln!(o, "DNS = {}", self.client_dns.trim());
        }
        let allowed = if self.full_tunnel {
            "0.0.0.0/0, ::/0".to_string()
        } else {
            let (me, prefix) = self.network()?;
            let net = u32::from(me) & (u32::MAX << (32 - prefix));
            format!("{}/{}", Ipv4Addr::from(net), prefix)
        };
        let _ = writeln!(
            o,
            "\n[Peer]\nPublicKey = {}\nPresharedKey = {}\nAllowedIPs = {allowed}\nEndpoint = {}\nPersistentKeepalive = 25",
            self.public_key(),
            p.preshared_key,
            if self.public_endpoint.is_empty() {
                format!("YOUR.SERVER.IP:{}", self.listen_port)
            } else {
                self.public_endpoint.clone()
            }
        );
        Ok(o)
    }

    /// The server-side wg-quick file.
    pub fn render_server(&self) -> String {
        let mut o = String::from("# Generated by Bastion.\n");
        let _ = writeln!(
            o,
            "[Interface]\nPrivateKey = {}\nAddress = {}\nListenPort = {}",
            self.private_key, self.address, self.listen_port
        );
        for p in &self.peers {
            let _ = writeln!(o, "\n# {}\n[Peer]\nPublicKey = {}", p.name, p.public_key);
            if !p.preshared_key.is_empty() {
                let _ = writeln!(o, "PresharedKey = {}", p.preshared_key);
            }
            let _ = writeln!(o, "AllowedIPs = {}", p.allowed_ips);
            if !p.endpoint.is_empty() {
                let _ = writeln!(o, "Endpoint = {}", p.endpoint);
            }
            if p.keepalive > 0 {
                let _ = writeln!(o, "PersistentKeepalive = {}", p.keepalive);
            }
        }
        o
    }

    /// Is the kernel interface currently present?
    pub fn is_up(&self) -> bool {
        std::path::Path::new("/sys/class/net")
            .join(&self.name)
            .exists()
    }

    pub fn write_conf(&self, home: &Home) -> Result<std::path::PathBuf> {
        home.ensure()?;
        let p = home.wg_dir().join(format!("{}.conf", self.name));
        write_private(&p, &self.render_server())?;
        Ok(p)
    }
}

pub fn qr_text(data: &str) -> Result<Vec<String>> {
    use qrcode::{EcLevel, QrCode, render::unicode};
    // level L keeps the code small enough to fit a normal terminal
    let code = QrCode::with_error_correction_level(data.as_bytes(), EcLevel::L)?;
    let s = code.render::<unicode::Dense1x2>().quiet_zone(true).build();
    Ok(s.lines().map(String::from).collect())
}

/// `wg-quick up|down <conf>`; needs root. Returns combined output.
pub fn wg_quick(action: &str, conf: &std::path::Path) -> Result<String> {
    let out = std::process::Command::new("wg-quick")
        .arg(action)
        .arg(conf)
        .output()
        .map_err(|e| anyhow::anyhow!("could not run wg-quick ({e}); install wireguard-tools"))?;
    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    if !out.status.success() {
        bail!("{}", s.trim());
    }
    Ok(s)
}

/// Live per-peer handshake/transfer data from `wg show <iface> dump` (needs root).
#[derive(Clone, Debug)]
pub struct PeerStat {
    pub public_key: String,
    pub last_handshake: u64,
    pub rx: u64,
    pub tx: u64,
}

pub fn peer_stats(iface: &str) -> Vec<PeerStat> {
    let Ok(out) = std::process::Command::new("wg")
        .args(["show", iface, "dump"])
        .output()
    else {
        return vec![];
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            if f.len() < 8 {
                return None;
            }
            Some(PeerStat {
                public_key: f[0].into(),
                last_handshake: f[4].parse().ok()?,
                rx: f[5].parse().ok()?,
                tx: f[6].parse().ok()?,
            })
        })
        .collect()
}

/// Apply config changes to a running interface without dropping connections.
pub fn reload(iface: &str, conf: &std::path::Path) -> Result<()> {
    let stripped = std::process::Command::new("wg-quick")
        .arg("strip")
        .arg(conf)
        .output()
        .map_err(|e| anyhow::anyhow!("could not run wg-quick ({e})"))?;
    if !stripped.status.success() {
        bail!("{}", String::from_utf8_lossy(&stripped.stderr).trim());
    }
    let tmp = conf.with_extension("stripped");
    write_private(&tmp, &String::from_utf8_lossy(&stripped.stdout))?;
    let out = std::process::Command::new("wg")
        .arg("syncconf")
        .arg(iface)
        .arg(&tmp)
        .output()
        .map_err(|e| anyhow::anyhow!("could not run wg ({e})"))?;
    let _ = std::fs::remove_file(&tmp);
    if !out.status.success() {
        bail!("{}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

/// What `wg-quick` runs or changes beyond the tunnel is not for us to pass on.
fn plain(conf: &str) -> bool {
    const KEYS: [&str; 9] = [
        "privatekey",
        "address",
        "listenport",
        "publickey",
        "presharedkey",
        "allowedips",
        "endpoint",
        "persistentkeepalive",
        "",
    ];
    conf.lines().all(|l| {
        let l = l.split('#').next().unwrap_or("").trim();
        let key = l.split('=').next().unwrap_or("").trim().to_lowercase();
        matches!(l, "" | "[Interface]" | "[Peer]") || !key.is_empty() && KEYS.contains(&&*key)
    })
}

/// `up`, `down` or `sync` (new settings without dropping connections) as root, through sudo.
pub fn tunnel(
    action: &str,
    name: &str,
    conf: &str,
    how: crate::selfupdate::Priv,
) -> Result<String> {
    if crate::helper::active() {
        let job = crate::helper::Job::Tunnel {
            action: action.into(),
            name: name.into(),
            conf: conf.into(),
        };
        return crate::helper::ask(job, how);
    }
    let fine = |c: char| c.is_ascii_alphanumeric() || "_-".contains(c);
    if name.is_empty() || name.len() > 15 || name.starts_with('-') || !name.chars().all(fine) {
        bail!("'{name}' cannot be the name of a tunnel");
    }
    if !matches!(action, "up" | "down" | "sync") || !plain(conf) {
        bail!("only plain tunnels can be switched from here");
    }
    const SCRIPT: &str = r#"set -e; umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH
command -v wg-quick >/dev/null || { echo "install wireguard-tools" >&2; exit 1; }
d=/run/bastion-wg; mkdir -p "$d"; cat "$3" > "$d/$2.conf"
if [ "$1" = sync ]; then
  wg-quick strip "$d/$2.conf" > "$d/$2.new"; wg syncconf "$2" "$d/$2.new"; rm -f "$d/$2.new"
else wg-quick "$1" "$d/$2.conf"; fi"#;
    crate::helper::with_file("conf", conf, |f| {
        let mut a: Vec<std::ffi::OsString> = ["sh", "-c", SCRIPT, "bastion-tunnel", action, name]
            .map(Into::into)
            .into();
        a.push(f.into());
        crate::selfupdate::sudo_run(&a, how)
    })?;
    Ok(match action {
        "sync" => "saved and applied to the running tunnel".into(),
        a => format!("{name} is {a}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tunnel_cannot_bring_commands_along() {
        let ok = "# Generated\n[Interface]\nPrivateKey = a=\nAddress = 10.0.0.1/24\nListenPort = 5\n\n# ann\n[Peer]\nPublicKey = b=\nAllowedIPs = 10.0.0.2/32\n";
        assert!(plain(ok));
        for bad in [
            "PostUp = sh",
            "postup=sh",
            " PreDown = x",
            "SaveConfig = true",
            "DNS = 1.1.1.1",
            "x",
        ] {
            assert!(!plain(&format!("{ok}{bad}\n")), "{bad}");
        }
    }
}
