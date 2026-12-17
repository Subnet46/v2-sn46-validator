#!/bin/sh
# Packs one target's release tarball: .github/package.sh <target> <version> <out dir>
# Run from the repo root after `cargo build --release --locked --target <target>`; BIN_DIR
# overrides where the built binary is. Same inputs, same bytes: sorted names, fixed owner and
# times (the last commit's), gzip without a name or time.
set -eu
target=$1 version=$2 out=$3
bin_dir=${BIN_DIR:-${CARGO_TARGET_DIR:-target}/$target/release}
pkg=sn46-validator-$target
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

mkdir "$stage/$pkg"
cp "$bin_dir/sn46-signer" "$bin_dir/sn46-audit" "$bin_dir/sn46-updater" README.md "$stage/$pkg/"
cp -R docs "$stage/$pkg/docs"
cp -R deploy "$stage/$pkg/deploy"
printf '%s\n' "$version" >"$stage/$pkg/VERSION"
find "$stage/$pkg" -type f -exec chmod 644 {} +
find "$stage/$pkg" -type d -exec chmod 755 {} +
chmod 755 "$stage/$pkg/sn46-signer" "$stage/$pkg/sn46-audit" "$stage/$pkg/sn46-updater"

mtime=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
mkdir -p "$out"
tar -C "$stage" --sort=name --mtime="@$mtime" --owner=0 --group=0 --numeric-owner -cf - "$pkg" |
	gzip -n -9 >"$out/$pkg.tar.gz"
echo "$out/$pkg.tar.gz"
