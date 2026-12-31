# Bastion

A TUI control panel for a **headless server**. The server runs without a screen;
Bastion is the remote control. Close it and everything keeps running.

Pure Rust. Each area ("goal") is its own module that works on its own, so you can
use Bastion as soon as the first one exists.

## Goals

| # | Goal | State |
|---|------|-------|
| F1 | **Networking**: HTTP(S) reverse proxy ([rpxy]), L4 proxy ([rpxy-l4]), WireGuard, resolver choice, DNS server | working |
| F2 | **Terminal**: embedded shell + any TUI as an "add-on" tab | working |
| F3 | **Mail & Cloud**: mail, calendar, contacts and files with [Stalwart] | working |
| F4 | **Files**: the accounts' files, limits | working |
| F5 | **Git** hosting on [girust](https://github.com/ZexCloud/girust) | working |
| F6 | **Containers**: apps with address, HTTPS, updates and backups | working |
| F7 | **Plugins**: add sections of your own or from others ([how to write one](docs/plugins.md)) | working |
| F8… | the sections plugins add | |

[rpxy]: https://github.com/junkurihara/rust-rpxy
[rpxy-l4]: https://github.com/junkurihara/rust-rpxy-l4
[Stalwart]: https://github.com/stalwartlabs/stalwart

## How it works

`~/.bastion/bastion.toml` (override with `--home` or `BASTION_HOME`) is the single source of truth.
Bastion **generates** the real configs from it (`run/rpxy.toml`, `run/rpxy-l4.toml`,
`wireguard/wg0.conf`, resolver files). rpxy and rpxy-l4 hot-reload their config, so
saving in the UI applies instantly with no restart. The proxies are never reimplemented:
Bastion supervises the real binaries (detached, pidfile in `run/`), so they survive the dashboard.

```
bastion   (short form: bst)  # open the dashboard
bastion status               # headless: what is running
bastion install rpxy         # newest release (static build) into ~/.bastion/bin
bastion install rpxy-l4
bastion install girust       # newest girust release, pre-releases included
bastion install girust-git   # ...or build it from source (needs cargo; npm adds the web UI)
bastion apply                # headless: regenerate + start everything (boot scripts / systemd)
bastion start|stop rpxy
bastion addon add btop btop  # new tab in the embedded terminal
```

### Networking screens

* **Overview** services, interfaces with live throughput graphs, listening ports (amber = exposed to the outside).
* **Ports** (automatic) say what should be reachable and Bastion sets up the proxies: see below.
* **HTTP proxy** sites: domain → upstreams, Let's Encrypt (ACME) or your own certs, load balancing, redirects.
* **L4 proxy** one public port, many services: route ssh / tls (by SNI) / quic / wireguard / socks5 / http by protocol.
  Unmatched traffic is dropped. Optional PROXY protocol so a proxy behind it still sees real client IPs.
* **WireGuard** tunnels, automatic keys (pure Rust x25519), per-client addresses, QR codes, live handshake/transfer.
* **DNS resolver** pick the resolver for this machine (Quad9, Mullvad, Cloudflare, ... or custom), DNS-over-TLS via systemd-resolved.
* **Git host** (F5) runs [girust](https://github.com/ZexCloud/girust): Bastion writes its `server.toml`, supervises it, can add it to the HTTP proxy under your domain (with `trusted_proxies` set), creates the first administrator from a form (the same thing the web `/setup` page does), lists/promotes accounts and makes online backups into `~/.bastion/backups/`.
* **DNS server** authoritative name server on [hickory-dns](https://github.com/hickory-dns/hickory-dns): zones, A/AAAA/CNAME/MX/TXT/NS/SRV/CAA records, serial bumped automatically, server restarted on every change (hickory has no hot reload).

### Keys

the F keys or `Tab` switch goals · `←/→` sections · `↑/↓` select · each screen shows its own keys in its panel title.
Inside the terminal goal every key goes to the program; `Alt+←/→` switches tabs, the F keys leave.

## Honest limits (v0.1)

* Bringing a WireGuard tunnel up uses the kernel through `wg-quick` and needs root: Bastion asks for your sudo password. A pure-Rust userspace backend
  (boringtun) is planned. Applying DNS to the system also needs root.
* Downloading rpxy / rpxy-l4 shells out to `curl` and `tar`.
* **DNS for your home** (DNS server tab, `f`): one form, and your devices get ads blocked and [OpenNIC](https://opennic.org) names (`.libre`, `.geek`, `.o` ...) found.
  * Everything goes to the provider you choose (AdGuard, Mullvad, Quad9 ...), OpenNIC's endings go to OpenNIC's servers, and names you list (`lan=192.168.1.1`) to a server of yours.
  * All of it is encrypted (DNS over TLS). That matters: many routers answer plain DNS themselves, whichever server it was meant for. Then nothing is blocked, OpenNIC names do not exist, and nothing tells you why. The Resolver tab says whether your network does that.
  * The list of endings comes from OpenNIC and is checked once a day. An ending that exists on the ordinary internet, too, is never taken over.
  * It only answers this machine, the home network and VPNs. It does not write down who looks up what.
  * To use it, set this server's address (shown there) as DNS on your router or on a device. `t` tests it, `b` on the Resolver tab uses it on the server itself. From the shell: `bastion dns`, `bastion dns on | off`.
  * While it is on, zones of your own on this server are only visible at home, too.
* hickory-dns comes with Bastion's releases, as the project publishes no programs. `bastion install hickory-dns-git` builds it from source.
* Port 53 needs root or `CAP_NET_BIND_SERVICE`.
* Listening-port process names are only visible for processes you may inspect (run as root to see all).

## Releases

Pre-releases with static Linux builds (x86_64 and aarch64) are on the GitHub releases page. Each tarball holds `bastion` and `bst`. `scripts/release.sh vX.Y.Z` builds and publishes one.

## Build

```
cargo build --release     # target/release/bastion
cargo test --all
```

Crates: `bastion-core` (all logic, no UI, unit-tested) and `bastion-tui` (ratatui front end + headless CLI).
Adding a goal = a new module in core + a screen in the TUI.

## Licence

MIT for now.

## Install names (Arch scheme)

Every service can be installed two ways: `NAME` downloads the newest release from GitHub, `NAME-git` builds the default branch from source (`rpxy-git`, `rpxy-l4-git`, `hickory-dns-git`, `girust-git`). In the dashboard press `i` for the release and `I` for the git build. Third-party daemons use stable releases only; girust also takes pre-releases while it has no stable one. hickory-dns publishes no binaries, so its "release" is the crates.io version, built here.

## Look and feel

* **Themes** (`T`): dark, light, dark/light colour-blind (blue/orange instead of green/red), dark/light ANSI (your terminal's own colours), nord, dracula, gruvbox, tokyo-night, catppuccin, mono. Moving the selection previews it live; "custom colours" changes single colours on top of a preset. Stored in `[ui]` / `[ui.colors]` in bastion.toml.
* **Interface filter** (`f` on the Overview): hide lo / bridges (br-*, docker0, virbr*) / veth / down interfaces, plus a `grep` over `ip -br a` style lines, e.g. `172\.` (only 172.x) or `-v ^br- | grep -v veth`. Flags: -v -i -w -F -E -e. The traffic graphs follow the filter.
* **Listening ports** show one line per port with v4 and v6 (and link-local) together; `v` cycles IPv4+IPv6 / IPv4 only / IPv6 only, `e` shows only ports reachable from outside.
* **Other VPNs** on the WireGuard tab: Tailscale, NetBird, ZeroTier, Nebula, Mullvad, NordVPN, WARP and any other wg interface are detected (read-only); `x` shows the vendor's own status output.

## Packages

Every pre-release carries, next to the tarballs:

* `bastion_VERSION_amd64.deb` / `bastion_VERSION_arm64.deb` for Debian-based distros (`sudo apt install ./bastion_*.deb`),
* `bastion-VERSION-1-x86_64.pkg.tar.zst` for Arch-based distros (`sudo pacman -U bastion-*.pkg.tar.zst`),
* `PKGBUILD` (installs the prebuilt release, x86_64 and aarch64) and `PKGBUILD-git` (package `bastion-git`, builds the newest commit from source).

The packages hold static binaries (`bastion` and `bst`) and have no dependencies. The Arch `.pkg.tar.zst` is assembled without Arch tools, so it has no `.MTREE`.

## Dynamic DNS (Networking tab 8)

Keeps hostnames pointed at this machine when your home address changes (home ISP, CG-NAT with IPv6).

* **Accounts** are defined once: dynv6, DuckDNS, Cloudflare, or your own: a **URL** (HTTP GET with `{host} {ipv4} {ipv6} {prefix}`) or a **command** (any script; it gets `BASTION_ACTION` = `update` | `txt-set` | `txt-clear`, `BASTION_HOST`, `BASTION_IPV4`, `BASTION_IPV6`, `BASTION_IPV6_PREFIX`, `BASTION_TXT_NAME`, `BASTION_TXT_VALUE`).
* **IPv6 = auto** (the default) publishes this machine's IPv6 address only when visitors can use it, because browsers try IPv6 first and an address nobody can reach makes a site slow or unreachable. It is published when the router opened its IPv6 firewall for Bastion, when there is no router in front, or when IPv4 cannot work at all (CG-NAT, no IPv4 on this name). Otherwise it is left out, and any IPv6 address the name still has at dynv6 or Cloudflare is removed, also one you added there yourself. The DDNS tab says which and why. Bastion goes by what the router reports; it does not test from outside. If you opened IPv6 in the router's settings by hand, choose `address`; `!` and `doctor` report it when the router is known to block it.
* **Hostnames** choose what to publish: IPv4, the machine's IPv6 address, or only the /64 **prefix** (dynv6 then combines it with the host ID/MAC you set up there). Switching IPv6 **off** also removes this machine's old IPv6 address from a dynv6 zone, because browsers would keep trying it first; one Bastion does not recognise is reported under `!` with a key to remove it. At other providers, remove it there. IPv6 comes from a stable public address on the chosen interface (temporary/privacy addresses are skipped).
* **Wildcard**: Bastion also keeps a `*.yourname` record, so every name under yours leads here and a new site needs no DNS work. This is automatic for dynv6 zones Bastion looks after for a site; for others turn on **Wildcard** in the entry (dynv6, Cloudflare), or type `*.yourname` as the host. DuckDNS does it by itself. Every 15 minutes Bastion checks that the dynv6 records of automatic sites and the wildcards are still there and puts missing ones back. Records that exist are never changed, and turning Wildcard off leaves the record at the provider (delete it on the Zones tab).
* **Background process** (`s`, or `bastion daemon start`, started by `bastion apply` when entries exist) keeps checking while the dashboard is closed and only contacts the provider when something changed. `bastion ddns update` forces an update; `bastion ddns status` shows the last results.
* Tokens are stored in `bastion.toml` (mode 0600). dynv6 and DuckDNS detect the IPv4 address themselves; for other providers Bastion asks the IPv4 lookup URL in the settings (`p`).

## Certificates (Networking tab 9)

Free HTTPS certificates through ACME with the **DNS-01 challenge**: no inbound port is needed, so it works behind a home ISP and CG-NAT, and it is the only way to get **wildcards** (`*.example.org`).

* Pick the CA: Let's Encrypt, Let's Encrypt staging (for testing), **ZeroSSL** (Bastion creates the free account credentials from your email), or any ACME directory URL (with optional EAB key id and HMAC key).
* The proof is a TXT record at `_acme-challenge.<domain>`, published through one of your **DNS accounts** (Dynamic DNS tab): dynv6, DuckDNS, Cloudflare, or your own `command`. A `command` account must **add** the TXT value on `BASTION_ACTION=txt-set` and remove that value on `txt-clear` (an apex name and its wildcard share one TXT name and need two values at once). DuckDNS can hold only one value, so it cannot do `example.org` + `*.example.org` in one certificate.
* The domain's DNS must really be served by that provider (for dynv6 that means a dynv6 zone).
* The background process renews 30 days before expiry (or after two thirds of the lifetime for short-lived certificates) and backs off after failures. `bastion cert issue [name]` requests now, `bastion cert status` lists them.
* **Space** switches a certificate off and on (`bastion cert off NAME` / `on NAME`). Off keeps the entry and its files, but no site uses it and it is not renewed. Sites move to another certificate that covers their name; an automatic site without one gets a new Let's Encrypt certificate requested for it, and is http only for that minute. With several usable certificates for a name, a real one is preferred over a test one.
* **From a test certificate to a real one without a gap:** press `a`, enter the same domains with CA `letsencrypt`, then `i`. When it is valid, press Space on the test certificate.
* In HTTP proxy, choose HTTPS = **managed cert** and put the certificate name in "Cert file"; rpxy picks the renewed files up by itself. Files live in `~/.bastion/acme/certs/<name>/` (private key mode 0600).
* Tested end to end against Pebble (the Let's Encrypt test server) with a wildcard and with two names; the real Let's Encrypt, ZeroSSL, dynv6, DuckDNS and Cloudflare endpoints have not been exercised yet.

## An account of its own (recommended for a server)

The first time you open Bastion on a machine it asks how it should run. **Its own account** is the choice for a server:

* Bastion and everything it hosts run as the user `bastion`: not as root and not as you. Nobody can log in as that user. If one of the hosted programs is broken into, it finds neither root nor your files.
* Everything is kept in `/var/lib/bastion`, which others on the machine cannot read, and starts at boot.
* Whoever is in the group `bastion` opens it by typing `bastion` or `bst`, **without `sudo`**. They do not have to be an administrator. `W` in the dashboard, or `bastion access add NAME`, lets somebody in. Members can also put files into the site folders in `/var/lib/bastion/sites`.
* **Only what needs root asks for your sudo password:** updates, the right to use ports 80 and 443 (`F`), installing Docker, switching WireGuard tunnels, and who may open Bastion.

How the root part works: the `bastion` command you typed stays open as you, and opens the dashboard as the service account. When something needs root, the dashboard passes your password to it, and it runs `sudo`. It takes only the jobs in that list, no commands, and only from the dashboard it opened itself.

Later, or without the dashboard: `W`, or `bastion setup` (it asks for the password by itself). `bastion setup --remove` takes the service and the way in away and keeps the account and its files. It needs systemd and `sudo`, and is meant for a machine where Bastion is new: a Bastion that is in use is not moved. To take one along, make a backup (`B`) and restore it on the new machine.

Good to know:

* Bastion's Terminal section is a shell of the service account, so `sudo` does not work in it.
* Folders in your own home are usually closed to the service account. Put websites into `/var/lib/bastion/sites` or, say, `/srv`.
* **Docker** weakens this: who may use Docker can become root. The account only gets it when you install Docker from Bastion.
* Someone who runs `bastion --home ~/.bastion` still gets a separate Bastion of their own.

## Running the chores at boot

Dynamic DNS and certificate renewal need something that runs regularly. Pick one:

* **systemd service (recommended):** press `!` and Enter on the reboot warning, or `i` on the DDNS tab, or run `bastion daemon install --system`. It asks for your sudo password once, installs `bastion.service`, starts it and checks that it is active. It runs as you, not as root, and starts at boot without anyone logging in. After a reboot it also starts the proxies, name server and git host that were running before; what you had stopped stays stopped. WireGuard tunnels are not included. An older per-user service is removed, and only one background process runs at a time.
* **User service:** `bastion daemon install` needs no root, but only starts at boot after `sudo loginctl enable-linger $USER`.
* **Your own scheduler:** `bastion tick` does one pass of everything that is due and exits. Example cron line: `* * * * * bastion --home ~/.bastion tick`. Or a systemd timer that runs the same command every minute. Passes never overlap (a lock file), so mixing with the daemon is safe.
* **Built-in fallback:** `bastion daemon start` (also started by `bastion apply`) runs a detached process. It does not survive a reboot by itself.

`--home` matters if you do not use `~/.bastion`.

## ZeroSSL

If you already have a ZeroSSL account, create EAB credentials in its dashboard (Developer section) and fill the "EAB key id" / "EAB HMAC key" fields; Bastion then uses them. Left empty, Bastion asks ZeroSSL to mint credentials for your email (this creates a ZeroSSL account for that address).

## Sidebar resources

Under the goals list, the sidebar shows CPU (whole machine, not per core), **RAM**, **zram** (data stored out of the device's size and, when there is room, the real RAM it takes and how well it compresses) and **Swap** (real disks only; zram swap is not counted twice), then your disks if there is height left. Bars and numbers are green, yellow from 60% and red from 85% full, in the theme's colours. `M` merges RAM and swap into one bar. RAM "used" does not count cache the kernel can drop. Disks with the same device mounted twice (btrfs subvolumes) show once.

## Git host reachability

girust listens on `0.0.0.0` by default so you can open it from another device; the Git screen lists the LAN addresses (`from LAN`). Choose `127.0.0.1` in its settings if it should only be reachable through the proxy. Existing installs that already saved `127.0.0.1` keep it until you change it.

## L4 proxy in front (one public port for everything)

On the L4 proxy tab press `p` and set **In front**. Then rpxy-l4 holds the public HTTPS port (the HTTP proxy's HTTPS port, normally 443; TCP and UDP/QUIC) and hands everything no route claims to the HTTP proxy, which moves to an internal port (default 8443). Your L4 routes can claim other traffic on 443 first: SSH, a mail server by SNI, WireGuard over UDP. Plain HTTP (port 80) stays on the HTTP proxy, and its https redirects point at the public port.

Limits: the HTTP proxy sees `127.0.0.1` as the client address for HTTPS (no PROXY header is sent, because rpxy accepts PROXY headers on all its ports and would then reject plain port-80 visitors). The internal port is still reachable directly unless your firewall blocks it. rpxy's own tls-alpn ACME mode does not pass through reliably; use the Certificates tab (DNS-01) instead.

## Guide

Press `?` in the dashboard for walkthroughs: putting a website online, opening other ports, WireGuard, the git host, Dynamic DNS, and what the words mean. Steps tick themselves off from your real setup, `Enter` takes you to the right screen, and `?` brings you back to the next unfinished step. It opens by itself on a fresh install.

## Ports: automatic mode (Networking tab 2)

Say what should be reachable and Bastion does the rest. The other tabs stay as the manual view.

**A website in two steps**

1. Press `a`. The first time, you are asked to connect your DNS: pick the provider and paste its token.
2. Type the name and where it goes, e.g. `blog.example.org` and `2368`. Done.

Bastion finds the account that controls the name, points the name at this machine and keeps it that way (for a dynv6 subdomain: a CNAME to your zone, a wildcard `*` record, and Dynamic DNS on the zone), requests a Let's Encrypt certificate, serves plain HTTP until it arrives and then switches to HTTPS, and renews it. The row shows where it stands, e.g. `DNS ✓ · certificate ✓ 78 days · HTTPS ✓`. Everything it creates appears on the DDNS and Certs tabs, and is removed again with the row (DNS records at the provider are left alone). Editing one of those by hand makes it yours: Bastion will not remove it. Turn **Automatic** off to get only the proxying.

Your router still has to forward ports 80 and 443 to this machine: press `u` and let Bastion do it (next section). Behind carrier-grade NAT only IPv6 visitors can reach it.

**No app, just a page?** See "Host your own site" below.

**Anything else** (`tcp`, `udp`, `tcp+udp`): the address is the public port (`2222`, `51820`), and each port gets its own rpxy-l4 process. `tcp` on the HTTPS port plus a name (`443 mail.example.org`) shares 443 by server name and needs **In front** on the L4 tab.

**Ports 80 and 443** belong to root. If Bastion is not running as root, the tab says so: press `F`, enter your sudo password once, and the proxy programs get the right to use them (`setcap cap_net_bind_service`). Reinstalling a proxy loses the right; press `F` again.

Keys: `a` add, `e` edit, `d` delete, `space` on/off, `r` apply now, `D` connect another DNS account. From the shell: `bastion ports`, `bastion ports sync`, `bastion apply`.

## Router: `u`

Visitors arrive at your home router first, which has to send them on to this machine. Press `u` on the Ports tab, then `a`: Bastion asks the router over **UPnP** to forward every port it serves, and keeps it that way. It is off until you switch it on.

* **What is forwarded:** the HTTP proxy's ports, the L4 proxy's port, and the public ports of your entries. `Space` leaves a single port alone. When an entry is closed or deleted its forward goes too, and switching the whole thing off removes all of them.
* **Only its own:** Bastion's forwards are called `bastion-<name>-<port>`; no other forward is changed. When another device holds a port, the screen says which one.
* **Kept alive:** forwards are leased for an hour and renewed by the background process, which looks every 5 minutes, so they come back after a router restart or when this machine gets another LAN address. Routers that refuse leases get permanent forwards.
* **When it cannot help:** the screen says so if the router itself has no public IPv4 address (another router in front, or CG-NAT). To notice that, Bastion compares the router's address with the one the IPv4 lookup URL sees, once an hour.
* **IPv6:** this forwarding is IPv4 only. If dynamic DNS publishes an IPv6 address, Bastion opens the router's IPv6 firewall too, where the router allows it (IGDv2 or PCP). Many do not; then only the router's own settings can.

From the shell: `bastion router`, `bastion router on | off | sync`, `bastion router skip 80/tcp`. Any program in your home network can use UPnP, which is why some routers have it switched off.

## Several sites, one connection

When a certificate covers several of your sites, browsers may load the second one over the connection they opened for the first. rpxy refuses that by default (error 421), and some browsers then show an error instead of trying again. Bastion therefore allows it as soon as two sites have HTTPS (`ignore_sni_consistency` in rpxy). **Shared conn.** in the HTTP proxy settings (`p`) turns that off.

## Mail & Cloud (F3)

Your own calendars, contacts and files, on your own server, for yourself and whoever you give an account. They sync with the apps already on phones and computers (CalDAV, CardDAV, WebDAV). Behind it is [Stalwart](https://stalw.art), a mail and collaboration server written in Rust.

* **Set up:** press `n`, choose an address (`cloud.example.org`) and make the first account. Bastion downloads Stalwart (checksum verified), sets it up without its web wizard, and adds a row on the Ports tab, which takes care of the name, HTTPS and the proxy.
* **Accounts:** `a` adds one, `e` sets a new password, `A` makes someone an administrator, `d` deletes the account with everything in it. Administrators can read everybody's data.
* **Connect:** `c` shows what to type into a phone, Thunderbird or a file manager. In a browser, `/account` is for passwords, app passwords and passkeys, `/admin` for everything else Stalwart can do.
* **Blocked?** After about 100 wrong passwords from one address Stalwart blocks it. A phone that still has an old password can do that to a whole household; `u` lets everybody in again. With the L4 proxy **In front**, Stalwart cannot tell visitors apart, so nobody is blocked for wrong passwords there: use strong ones.
* **Memory:** about 150 to 200 MB when idle. On machines with less than 2 GB Bastion gives it smaller caches.
* **Where:** everything is in `~/.bastion/stalwart/data`; back that folder up while Stalwart is stopped. It only listens on this machine (`127.0.0.1:8920`), behind the HTTP proxy. Bastion manages it with an account of its own called `bastion`; do not delete that.
* A Stalwart installed by other means is left alone and not used.

### Mail with the outside world: `m`

`m` on the Mail & Cloud screen lets the accounts send and receive real mail as `name@yourdomain`:

* **Ports:** 25 (from other servers), 465 (sending from your apps) and 993 (reading in your apps), all encrypted with the certificate Bastion keeps. They have to be forwarded on the router; Bastion does that if it looks after the router (`u` on the Ports tab). Without root, press `F` on the Ports tab once.
* **DNS records** at dynv6: MX, SPF, DKIM, DMARC and the entries apps look for. Existing records are never changed: a contradiction is reported. They are checked every 15 minutes, which also publishes new signing keys, and are removed again when you switch mail off. For other providers `v` lists them to copy.
* **Thunderbird** needs only name, address and password; the settings are found through `autoconfig.yourdomain`. `c` shows them for typing in by hand.
* **`v`** checks ports, certificate, records and whether other mail servers can be reached; `t` repeats that last test. For it Bastion opens a connection to Google's mail server on port 25 and reads its greeting, nothing is sent. **`o`** lists mail still to be delivered and why.
* **Sending is direct, without a relay.** Many home connections block port 25 to the outside, and big providers put mail that comes straight from a home connection into spam or refuse it: such addresses are on public block lists, and usually have no matching reverse name. A refusal comes back to the sender's inbox with the reason. Receiving is not affected by that, only by a blocked port 25 towards you.

## Files (F4)

A file browser for the storage of the Mail & Cloud accounts, like a small cloud drive of your own. Pick an account with `Enter`, then:

* `u` copies a file or folder of this server into the open folder, `g` copies one out to this server. Nothing is ever replaced: a second `photo.jpg` becomes `photo (2).jpg`.
* `n` makes a folder, `e` renames or moves (`Papers/2026/letter.pdf` counts from the top), `d` deletes.
* In the list of accounts, `L` limits how much space an account may use, mail included.
* `c` shows how to open the same files on Windows, macOS, Linux and phones. Any app that speaks WebDAV works.

**Largest file:** Stalwart keeps an upload in memory and needs about four times its size, so one big video could bring a small machine down. Bastion therefore sets the limit from the memory: 1/12 of it, at least 25 MiB and at most 1 GiB (about 74 MiB with 892 MB of memory). `l` changes it.

Whoever runs the server can see all files in it; Bastion uses its administrator account for this screen.

## Proving that a domain is yours

Fluxer, Discord and many other sites let you connect a domain to your profile, and first want proof that it is yours. Press `v` on the Zones tab and paste the **Host** and the **Value** the site shows; Bastion adds that TXT record at your DNS provider. Wait about a minute and press Verify there. A new try for the same site replaces the old text. Most sites look only once, but some check again later, so leave the record in place; `d` on the Zones tab removes it. From the shell: `bastion prove _fluxer.example.org fluxer-verification=...`

## Containers (F6)

Run other people's apps, each closed off in its own container, with a name and HTTPS like your sites.

* **Docker** is needed once: `i` installs and starts it with the system's own packages (asks for sudo). Whoever may use Docker can do anything on the machine, so only give it to people you would give root.
* **Ready-made:** `n` offers a password manager (Vaultwarden), notes (Memos), push messages (ntfy), news (FreshRSS), bookmarks (linkding), a budget (Actual), monitoring (Uptime Kuma) and a drawing board (Excalidraw). `Enter` fills in the form; the hint under the list says what to do first, which for most is: open it at once and create your account, before somebody else does.
* **Any other image:** `a`, with its name from hub.docker.com or another registry, the port of its web page, and the folders to keep.
* **Data** of the folders listed under "Data" survives updates and is part of the backups; each app is stopped for a moment while it is saved. A folder of this server (`/srv/music:/music`) can be used too, but is not backed up. System folders and Docker's own socket are refused.
* **Changes and updates** (`e`, `u`) put a new container next to the old one. If the new one does not stay up for three seconds, the old one comes back and the reason is shown.
* **Ports:** the web page is only reachable through the HTTP proxy. "More ports" are open to everybody, and Docker opens them past the system's firewall (ufw and the like).
* **Rest:** `space` on/off, `l` log, `r` restart, `x` shell inside, `d` remove (keeps the data unless you say otherwise), `t` removes unused images, `o` lists containers made without Bastion, which it never touches. From the shell: `bastion apps`, `bastion apps update [NAME]`.
* On a small machine watch the memory shown per app, and set a limit under "Memory" for hungry ones.

**Another engine than Docker:** everything goes through a small interface (`engine.rs`). A program that speaks Docker's API only needs its socket set under `p`; any other needs one `impl Engine`. Apps, addresses and backups stay as they are.

## Plugins (F7)

A plugin adds a section of its own, listed after F7. `n` shows what there is to get, `a` adds one from
elsewhere: `owner/name` on GitHub (its newest release), an https address or a file. `space` switches one
off with everything it runs, `e` opens its settings, `u` updates it, `d` removes it.

**Buckets.** The list under `n` comes from [ZexCloud/bastion-plugins](https://github.com/ZexCloud/bastion-plugins):
one repository for many plugins, like the buckets of Scoop. `b` there adds other people's buckets. Every
file is checked against the checksum in the list, and F7 says when a bucket has something newer.

**In Bastion's bucket:** Minecraft (a server with [Pumpkin](https://pumpkinmc.org), in Rust), Services (what
systemd runs), Pulse (live graphs).

There are two kinds:

- **sandboxed** (WebAssembly, from any language): can do nothing but ask Bastion, and Bastion only does
  what you agreed to when installing it: which hosts it may reach, which files it may read, which
  programs it may run. An update that wants more asks again. Bastion's own folder, with your passwords,
  is always off limits. Memory and working time are limited.
- **native** (a normal Rust program): nothing holds it back. Its list of permissions says what it means
  to do, not what it can do. Only install what you trust.

A permission to run a program is only as harmless as that program, above all when Bastion runs as root;
`!` marks the ones to think about.

A plugin may also work while the dashboard is closed, keep programs running, give them an address, open
ports on the router, and report problems under `!`. A file that changed since you installed it is not run. Plugins and what they
keep are in the backups.

On the command line: `bastion plugin [list|add|update|remove|on|off|set|log|bucket|new|check]`,
e.g. `bastion plugin add pumpkin`.
Writing one: [docs/plugins.md](docs/plugins.md); `bastion plugin new my-plugin` starts a Rust one.

## Restart everything: `R`

`R` anywhere lists what runs: proxies, open ports, DNS server, git server, Mail & Cloud, containers, plugins'
programs and the background process, plus the dashboard itself after an update. `Enter` restarts all of it in
a sensible order, `space` leaves one out. What you stopped stays stopped, and tunnels are not touched, since
you may be connected through one. If something does not start again, the others still get their turn and the
reason is shown. From the shell: `bastion restart`, or `bastion restart girust` for one.

## Backups: `B`

`B` anywhere shows the backups. `a` makes one every night (the first at once), `b` makes one now, `Enter` brings one back, `p` holds the settings.

* **What is in it:** Bastion's settings and certificates, the sites hosted here, everything in Mail & Cloud, the git server, and the data of your apps in containers. Not included: WireGuard's running state, apps you run yourself behind the proxy, and the server's operating system. Everything keeps running meanwhile; Stalwart and girust make consistent copies of themselves.
* **Where:** one folder per backup in `~/.bastion/backups`; the last 7 are kept. That does not help when the disk fails, so set **Second copy** to a folder on another disk, e.g. a USB drive. When the drive is not connected, Bastion says so instead of writing somewhere else.
* **Bringing back:** choose everything or one part. Nothing is deleted: what was there is moved to `~/.bastion/before-restore-...`, and moved back if the restore fails. Remove that folder when all is well.
* **Other devices** (`o`): every backup can also go to another machine. `a` adds one; it is tried at once, and gets the newest backup.
  * **SSH**: another Linux machine, a NAS, a storage box. The password is used once to put a key of Bastion's there, which may only move files, and is then forgotten.
  * **Windows shares (SMB)**, **WebDAV** (Nextcloud, another Bastion's Files), **S3** (Backblaze, Hetzner, Garage, AWS ...), **FTP with TLS**, and with `rclone` installed everything that knows (Google Drive, Dropbox ...).
  * The copies are **encrypted**. Bastion makes the password; write it down and keep it elsewhere, because without it nobody opens them (`w` shows it). The format is [age](https://age-encryption.org), so `age -d FILE | tar x` works without Bastion.
  * As many are kept there as here. Only files Bastion made are ever deleted. A device that is off gets its copy when it is back.
  * `Enter` shows the backups on a device and gets one here, to bring it back as usual. On a new server: add the device again, set the password under `p`, then `Enter`.
* **On a new machine:** install Bastion, connect the drive and run `bastion backup restore /mnt/usb/bastion/bastion-20261223-030000`. Stalwart and girust are downloaded if needed. Folders of sites outside Bastion's own go back to where they were. The name's DNS follows by itself, the router ports too if Bastion looks after them.
* **Keep it safe:** backups hold passwords, private keys and mail. Here and on a USB drive they are not encrypted; the copies on other devices are.

From the shell: `bastion backup now | list | on | off`, `bastion backup restore NAME [--only settings|sites|cloud|git|apps]`, `bastion backup devices | send | fetch DEVICE [FILE]`.

## Host your own site: `n`

On the Ports tab press `n`, type a name (`hello.example.org`) and, if you like, a heading and some text. Bastion makes a folder with a first page and serves it; the name, HTTPS and the on/off switch work as for any other row. You need no web server.

* **Write it:** `w` opens the page in your editor (`$VISUAL`, `$EDITOR`, nano or vi) in the embedded terminal. Or copy a finished website into the folder shown under the table (`~/.bastion/sites/<name>/`), or point **Folder** at your own.
* **Hand over files:** a folder without an `index.html` shows a list of its files.
* **For a while:** **Online for** closes it by itself after an hour, a day, a week... The files stay; `e` gives it more time.
* **For a friend:** set a **Password** (any user name works). It is only ever asked for over HTTPS. The name of every site with a certificate is listed publicly, so an unusual name alone keeps nothing private.

Only plain files are served (HTML, CSS, JavaScript, images, downloads), nothing runs on the server. Hidden files, backup copies (`index.html.bak`, `index.bak.html`, `index.html~`, `.old`, `.orig`, `.save`, `.swp`, `.tmp`...) and links leading out of the folder are never served or listed. **Every other file in the folder can be opened by anyone who knows or guesses its name**, linked or not, so keep private things elsewhere. Folders holding private data (your home, Bastion's own) are refused as a site's folder. The background process does the serving, on `127.0.0.1:8911` behind the HTTP proxy (`[sites] port` in `bastion.toml`), so install it to start at boot (`!` offers that).

## Groups: `g` and `G`

`G` puts the selected row into a group: type a name such as `nextcloud` or `my sites`. `g` picks what to show: everything, one group, or only what is ungrouped. The filter stays on across Ports, HTTP proxy, L4 proxy, WireGuard, DDNS and Certs, and what you add meanwhile joins that group. Names and certificates Bastion made for a row follow the row's group. In the `g` list, `r` renames or dissolves a group; a group is only a label, so nothing in it is ever deleted.

## When something does not work: `!`

The header shows `⚠ n problems` when the settings cannot work, and saving something that creates such a problem says so at once. Press `!` for the list; `Enter` applies the offered fix. It catches, among others:

* a certificate for `*.example.org` but not `example.org`, or one from the test server;
* a site left on plain http although a certificate covers it, or **In front** with no HTTPS site;
* a router that does not forward a served port, or an old IPv6 address that is still published;
* dynamic DNS on a wildcard name, a port forwarded to itself, `0.0.0.0` used as a target;
* an app that does not answer, or a stopped (or not boot-started) background process.

`c` on that screen, or `bastion doctor`, follows each website: name resolves → it is this machine → port listening → certificate → app answers → proxy serves it, and stops at the first broken link. These checks run on the server, so they cannot prove the internet can reach it.

## Changing settings from two places

`bastion.toml` may be changed while a dashboard is open: by the command line, a second dashboard or an editor. The dashboard notices and reloads it. Saving only writes what was changed on that side and keeps the rest; if both sides changed the same setting, the one saving last wins and the dashboard says which it was. A file with a mistake in it is reported and never overwritten.

* **After an update**, windows of the old version that are still open are listed under `!`. Bastion 0.16 and older cannot read the new settings; if one overwrites them, that is undone at once and its file is put aside as `bastion.toml.old-version`. For the same reason an older file needs `version = 1` at the top if you want to put it back by hand.
* `logs/settings.log` notes every change: when, which program and version, and which settings (names only, no values, except the IPv6 mode).

## Updating Bastion itself

`bastion update` (or `U` in the dashboard) downloads the newest release from GitHub, checks it against the release's `SHA256SUMS`, and swaps it in (both `bastion` and `bst`). Running services are not touched; the background process is restarted so it runs the new code; `R` then restarts the dashboard and everything else.

* **Stable releases only by default.** Turn on pre-releases in the `U` form, or `bastion update --prereleases on` (`off` to go back); `--pre` includes them for one run only.
* `bastion update --check` only says whether something newer exists. `--force` reinstalls even if it is not newer.
* It replaces the program that is running, so it needs write access to that folder. When the folder belongs to root (e.g. `/usr/bin`), the dashboard pops up a **sudo password** box (the command line lets sudo ask on the terminal). The password is checked with `sudo -v`, handed to a single `sudo -S` call through stdin (never on a command line), wiped from memory afterwards and never saved; with passwordless sudo no box appears. Without sudo, run Bastion as root. If Bastion came from pacman or apt, the package database no longer matches the files afterwards; prefer updating through the package manager there.
* Nothing is contacted until you ask.

## Zones and records (Networking tab 10, key `0`)

Edit the DNS records at your provider from the dashboard, using the same HTTP token as Dynamic DNS. For now this works with **dynv6** accounts (its REST API v2); other providers need a different API and are not in the editor yet.

* Pick the account with `[` `]`, a zone with `↑/↓`, `Enter` to move into its records (`Esc` back). `a` adds, `e` edits, `d` deletes (with a confirmation), `r` re-reads from the provider. `n` creates a zone and `X` deletes one with all its records.
* Record types: A, AAAA, CAA, CNAME, MX, SPF, SRV, TXT. The form checks the values first (an A record must be an IPv4 address, MX needs a priority, SRV priority/weight/port, CAA a tag). The type of an existing record cannot be changed; delete and add instead.
* A token limited to one zone only shows that zone and cannot create zones. Creating and revoking tokens, SSH keys and TSIG keys is done on dynv6.com.
* Changes go straight to dynv6. The A/AAAA records at the zone itself are the ones Dynamic DNS keeps updating, and a certificate request adds and removes its own `_acme-challenge` TXT records, so leave those alone.
* Tab names were shortened to fit (Resolver, Certs).
