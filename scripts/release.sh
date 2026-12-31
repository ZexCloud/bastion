#!/usr/bin/env bash
# Build static linux x86_64 + aarch64 and publish ONE GitHub pre-release holding everything:
#   tarballs (both arches), .deb (amd64, arm64), Arch .pkg.tar.zst (x86_64),
#   hickory-dns with encrypted DNS (both arches), which Bastion downloads when needed,
#   PKGBUILD (prebuilt, checksummed) and PKGBUILD-git (builds from source), SHA256SUMS.
# usage: scripts/release.sh v0.5.0 "notes"
set -euo pipefail
tag=$1; notes=${2:-"Pre-release build for testing."}
ver=${tag#v}
out=dist/$tag; rm -rf "$out"; mkdir -p "$out"
desc="TUI control panel for a headless server: proxies, WireGuard, DNS, git host, terminal"

# hickory-dns publishes no programs, and one built with its usual options has no encrypted DNS
hickory=0.26.4
export CC_x86_64_unknown_linux_musl=gcc CC_aarch64_unknown_linux_musl=aarch64-linux-gnu-gcc
# `cargo install` does not look into .cargo/config.toml
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=aarch64-linux-gnu-gcc

for t in x86_64-unknown-linux-musl aarch64-unknown-linux-musl; do
  cargo build --release --target $t
  arch=${t%%-*}
  CARGO_TARGET_DIR=target/hickory cargo install hickory-dns --version $hickory --locked --force \
    --no-default-features --features resolver,blocklist,tls-ring,https-ring,webpki-roots \
    --target $t --root target/hickory/$arch
  cp target/hickory/$arch/bin/hickory-dns "$out/hickory-dns-linux-$arch"
  bin=target/$t/release
  # --- tarball
  d=$(mktemp -d); cp $bin/bastion $bin/bst README.md LICENSE "$d"
  tar czf "$out/bastion-$tag-linux-$arch.tar.gz" -C "$d" .
  rm -rf "$d"
  # --- .deb
  case $arch in x86_64) debarch=amd64;; aarch64) debarch=arm64;; esac
  d=$(mktemp -d)
  install -Dm755 $bin/bastion "$d/usr/bin/bastion"
  install -Dm755 $bin/bst "$d/usr/bin/bst"
  install -Dm644 README.md "$d/usr/share/doc/bastion/README.md"
  install -Dm644 LICENSE "$d/usr/share/doc/bastion/copyright"
  mkdir -p "$d/DEBIAN"
  size=$(du -sk "$d/usr" | cut -f1)
  cat > "$d/DEBIAN/control" <<EOF
Package: bastion
Version: $ver
Section: admin
Priority: optional
Architecture: $debarch
Installed-Size: $size
Maintainer: ZexCloud <https://github.com/ZexCloud>
Homepage: https://github.com/ZexCloud/bastion
Recommends: curl, tar, sudo, libcap2-bin
Description: $desc
 Static binary (no dependencies). Run \`bastion\` or \`bst\`.
EOF
  if command -v dpkg-deb >/dev/null; then
    dpkg-deb --root-owner-group -Zgzip --build "$d" "$out/bastion_${ver}_${debarch}.deb" >/dev/null
  else
    # no dpkg here: assemble the .deb (ar of debian-binary, control.tar.gz, data.tar.gz) by hand
    w=$(mktemp -d); echo 2.0 > "$w/debian-binary"
    tar --owner=0 --group=0 --numeric-owner -czf "$w/control.tar.gz" -C "$d/DEBIAN" .
    tar --owner=0 --group=0 --numeric-owner -czf "$w/data.tar.gz" -C "$d" usr
    (cd "$w" && ar rc "$OLDPWD/$out/bastion_${ver}_${debarch}.deb" debian-binary control.tar.gz data.tar.gz)
    rm -rf "$w"
  fi
  rm -rf "$d"
done

# --- Arch package (x86_64), assembled by hand so no Arch tools are needed here
d=$(mktemp -d); bin=target/x86_64-unknown-linux-musl/release
install -Dm755 $bin/bastion "$d/usr/bin/bastion"
install -Dm755 $bin/bst "$d/usr/bin/bst"
install -Dm644 README.md "$d/usr/share/doc/bastion/README.md"
install -Dm644 LICENSE "$d/usr/share/licenses/bastion/LICENSE"
size=$(du -sb "$d/usr" | cut -f1)
cat > "$d/.PKGINFO" <<EOF
pkgname = bastion
pkgbase = bastion
pkgver = $ver-1
pkgdesc = $desc
url = https://github.com/ZexCloud/bastion
builddate = $(date +%s)
packager = ZexCloud
size = $size
arch = x86_64
license = MIT
conflict = bastion-git
EOF
(cd "$d" && tar --owner=0 --group=0 --numeric-owner --sort=name -I 'zstd -19 -T0' \
  -cf "$OLDPWD/$out/bastion-$ver-1-x86_64.pkg.tar.zst" .PKGINFO usr)
rm -rf "$d"

# --- PKGBUILDs
sx=$(sha256sum "$out/bastion-$tag-linux-x86_64.tar.gz" | cut -d' ' -f1)
sa=$(sha256sum "$out/bastion-$tag-linux-aarch64.tar.gz" | cut -d' ' -f1)
sed "s/@VER@/$ver/; s/@SHA_X86@/$sx/; s/@SHA_ARM@/$sa/" packaging/arch/PKGBUILD.in > "$out/PKGBUILD"
cp packaging/arch/PKGBUILD-git "$out/PKGBUILD-git"

# --- hickory-dns is theirs: its licences go with it
for l in LICENSE-MIT LICENSE-APACHE; do
  curl -fsSL "https://raw.githubusercontent.com/hickory-dns/hickory-dns/v$hickory/$l"; echo
done > "$out/hickory-dns-LICENSES.txt"

(cd "$out" && sha256sum * > SHA256SUMS)
[ -z "${DRY_RUN:-}" ] || { echo "dry run: built $out"; exit 0; }
gh release create "$tag" "$out"/* --prerelease --title "Bastion $tag" --notes "$notes"
