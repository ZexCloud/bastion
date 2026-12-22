//! System resources for the sidebar: CPU, RAM, zram, swap and disks. Reads /proc and /sys only.

use std::collections::HashSet;

#[derive(Clone, Debug, Default)]
pub struct Zram {
    /// What zram holds, uncompressed (bytes).
    pub stored: u64,
    /// Real RAM the compressed data takes (bytes).
    pub ram_used: u64,
    /// Size of the zram swap devices (bytes).
    pub size: u64,
}

#[derive(Clone, Debug, Default)]
pub struct Disk {
    pub mount: String,
    pub total: u64,
    pub used: u64,
}

#[derive(Clone, Debug, Default)]
pub struct Sys {
    /// Whole-machine CPU use, 0.0..=1.0 (average over all cores).
    pub cpu: f64,
    pub ram_total: u64,
    /// Memory in use, not counting cache that can be dropped.
    pub ram_used: u64,
    pub zram: Option<Zram>,
    /// Swap on real disks (zram swap is reported separately).
    pub swap_total: u64,
    pub swap_used: u64,
    pub disks: Vec<Disk>,
}

/// Remembers the previous /proc/stat reading, since CPU use is a difference between two.
#[derive(Default)]
pub struct Sampler {
    prev: Option<(u64, u64)>,
}

fn cpu_times() -> Option<(u64, u64)> {
    let s = std::fs::read_to_string("/proc/stat").ok()?;
    let line = s.lines().next()?;
    let v: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|x| x.parse().ok())
        .collect();
    if v.len() < 5 {
        return None;
    }
    // user nice system idle iowait irq softirq steal
    let idle = v[3] + v.get(4).copied().unwrap_or(0);
    let total: u64 = v.iter().take(8).sum();
    Some((total, idle))
}

pub fn parse_meminfo(s: &str) -> (u64, u64, u64, u64) {
    let get = |k: &str| -> u64 {
        s.lines()
            .find_map(|l| l.strip_prefix(k))
            .and_then(|r| r.trim().trim_end_matches("kB").trim().parse::<u64>().ok())
            .unwrap_or(0)
            * 1024
    };
    let total = get("MemTotal:");
    let avail = if s.contains("MemAvailable:") {
        get("MemAvailable:")
    } else {
        get("MemFree:") + get("Buffers:") + get("Cached:")
    };
    (
        total,
        total.saturating_sub(avail),
        get("SwapTotal:"),
        get("SwapFree:"),
    )
}

/// `(device, size, used)` for every active swap area, from /proc/swaps (sizes are KiB there).
pub fn parse_swaps(s: &str) -> Vec<(String, u64, u64)> {
    s.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            Some((
                f.first()?.to_string(),
                f.get(2)?.parse::<u64>().ok()? * 1024,
                f.get(3)?.parse::<u64>().ok()? * 1024,
            ))
        })
        .collect()
}

fn zram_stats() -> Option<Zram> {
    let mut z = Zram::default();
    let mut any = false;
    for e in std::fs::read_dir("/sys/block").ok()?.flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if !n.starts_with("zram") {
            continue;
        }
        let size = std::fs::read_to_string(e.path().join("disksize"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        // the module makes an empty device that nobody has set up
        if size == 0 {
            continue;
        }
        let mm = std::fs::read_to_string(e.path().join("mm_stat")).unwrap_or_default();
        let f: Vec<u64> = mm
            .split_whitespace()
            .filter_map(|x| x.parse().ok())
            .collect();
        if f.len() >= 3 {
            z.stored += f[0];
            z.ram_used += f[2];
        }
        z.size += size;
        any = true;
    }
    any.then_some(z)
}

/// `1.5G`, `446M`, `8K`: short enough for the sidebar. A little is never shown as nothing.
pub fn short_bytes(b: u64) -> String {
    let g = b as f64 / 1_073_741_824.0;
    if g >= 100.0 {
        format!("{g:.0}G")
    } else if g >= 1.0 {
        format!("{g:.1}G")
    } else if b == 0 || b >= 1_048_576 {
        format!("{:.0}M", b as f64 / 1_048_576.0)
    } else {
        format!("{}K", b.div_ceil(1024))
    }
}

const REAL_FS: [&str; 12] = [
    "ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "zfs", "vfat", "exfat", "ntfs", "ntfs3",
    "fuseblk",
];

fn disks() -> Vec<Disk> {
    let mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
    let mut seen = HashSet::new();
    let mut out = vec![];
    for l in mounts.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        let (Some(dev), Some(mp), Some(fs)) = (f.first(), f.get(1), f.get(2)) else {
            continue;
        };
        if !REAL_FS.contains(fs) || !dev.starts_with('/') && *fs != "zfs" {
            continue;
        }
        // the same device mounted twice (btrfs subvolumes, bind mounts): show it once
        if !seen.insert(dev.to_string()) {
            continue;
        }
        let mp = mp.replace("\\040", " ");
        let Ok(s) = nix::sys::statvfs::statvfs(mp.as_str()) else {
            continue;
        };
        let bs = s.fragment_size();
        let total = s.blocks() * bs;
        if total == 0 {
            continue;
        }
        let free = s.blocks_free() * bs;
        out.push(Disk {
            mount: mp,
            total,
            used: total.saturating_sub(free),
        });
    }
    out
}

impl Sampler {
    pub fn read(&mut self, with_disks: bool) -> Sys {
        let mut sys = Sys::default();
        if let Some((t, i)) = cpu_times() {
            if let Some((pt, pi)) = self.prev {
                let dt = t.saturating_sub(pt);
                if dt > 0 {
                    sys.cpu = (1.0 - i.saturating_sub(pi) as f64 / dt as f64).clamp(0.0, 1.0);
                }
            }
            self.prev = Some((t, i));
        }
        let mi = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
        let (total, used, swap_total, swap_free) = parse_meminfo(&mi);
        sys.ram_total = total;
        sys.ram_used = used;
        sys.zram = zram_stats();
        // /proc/meminfo's swap counts zram swap too; take it out so disk swap shows alone
        let swaps = std::fs::read_to_string("/proc/swaps").unwrap_or_default();
        let (mut zs, mut zu) = (0, 0);
        for (dev, size, u) in parse_swaps(&swaps) {
            if dev.contains("zram") {
                zs += size;
                zu += u;
            }
        }
        sys.swap_total = swap_total.saturating_sub(zs);
        sys.swap_used = swap_total.saturating_sub(swap_free).saturating_sub(zu);
        if with_disks {
            sys.disks = disks();
        }
        sys
    }
}
