#!/usr/bin/env bash
# Build static linux x86_64 + aarch64 tarballs and publish a GitHub pre-release.
# usage: scripts/release.sh v0.1.1 "notes"
set -euo pipefail
tag=$1; notes=${2:-"Pre-release build for testing."}
out=dist/$tag; rm -rf "$out"; mkdir -p "$out"
for t in x86_64-unknown-linux-musl aarch64-unknown-linux-musl; do
  cargo build --release --target $t
  arch=${t%%-*}
  d=$(mktemp -d); cp target/$t/release/bastion target/$t/release/bst README.md LICENSE "$d"
  tar czf "$out/bastion-$tag-linux-$arch.tar.gz" -C "$d" .
  rm -rf "$d"
done
(cd "$out" && sha256sum *.tar.gz > SHA256SUMS)
gh release create "$tag" "$out"/* --prerelease --title "Bastion $tag" --notes "$notes"
