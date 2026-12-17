#!/bin/sh
# Installs the SN46 validator (sn46-signer, which also runs the watchdog, sn46-audit and
# sn46-updater) from a release of Subnet46/v2-sn46-validator.
#
#   curl -fsSL https://raw.githubusercontent.com/Subnet46/v2-sn46-validator/dev/install.sh |
#     SN46_HOTKEY=<the validator hotkey's ss58> sh -s -- --system
#
# Every release is checked before anything from it runs: its RELEASE record must carry the fleet
# root's signature (the key below, also built into the updater), the record names the sha256 of
# the release's SHA256SUMS, and SHA256SUMS names the tarball's.
#
# --system (with sudo): the `sn46` user; /opt/sn46/validator/<release>/ with a `current` link and
# /usr/local/bin/sn46-* pointing into it; the systemd units (the updater's included), never
# enabled or started; the example configs in /etc/sn46. With SN46_HOTKEY also, each only when
# missing: the signer's and the auditor's keys, and /etc/sn46/signer.toml and audit.toml filled
# from the examples with the hotkey and the two public keys. Without SN46_HOTKEY no key and no
# config is written. Once the updater has run (sn46-updater.timer) it owns the install: a later
# run of this script then only adds the release's directory and changes nothing else (no link,
# no unit, no example, no key or config; systemd is not reloaded).
# Without --system: the binaries in ~/.local/bin (SN46_BIN_DIR), the units and examples in
# ~/.local/share/sn46; no updater.
# SN46_VERSION=v0.2.0 picks a release (default: the latest). SN46_RELEASES points at another copy
# of the releases page (file:// for tests). Safe to run again: it says what it changed.
set -eu

repo=Subnet46/v2-sn46-validator
releases=${SN46_RELEASES:-https://github.com/$repo/releases}
version=${SN46_VERSION:-latest}
# The fleet root's ed25519 public key (2b9ddb2b...2e32), the only signer of releases (ADR 0024).
root_pem='-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAK53bK1s2J+2z7aNdGMcpbBFwvh2IrwAcV28wyI5BLjI=
-----END PUBLIC KEY-----'
[ -z "${SN46_ROOT_PEM:-}" ] || root_pem=$SN46_ROOT_PEM # a test root, for rehearsals only
opt=/opt/sn46/validator
binaries="sn46-signer sn46-audit sn46-updater"

say() { printf 'sn46: %s\n' "$*"; }
die() { printf 'sn46: error: %s\n' "$*" >&2; exit 1; }
has() { command -v "$1" >/dev/null 2>&1; }

usage() {
	cat <<'EOF'
usage: install.sh [--system]
  --system  installs under /opt/sn46/validator with links in /usr/local/bin, the keys, the
            systemd units (the updater's included) and the sn46 user, with sudo
  without   the binaries in ~/.local/bin, the units in ~/.local/share/sn46, no updater
  SN46_HOTKEY=<ss58>   makes the two keys and /etc/sn46/signer.toml and audit.toml when missing
                       (--system)
  SN46_VERSION=vX.Y.Z  a given release instead of the latest
  SN46_BIN_DIR=<dir>   another directory for the binaries (without --system)
EOF
}

system=0
for arg; do
	case $arg in
	--system) system=1 ;;
	-h | --help) usage; exit 0 ;;
	*) die "unknown option: $arg (try --help)" ;;
	esac
done

[ "$(uname -s)" = Linux ] || die "only Linux is supported, not $(uname -s)"
case $(uname -m) in
x86_64 | amd64) target=x86_64-unknown-linux-gnu ;;
aarch64 | arm64) target=aarch64-unknown-linux-gnu ;;
*) die "no release for $(uname -m): build from source (README)" ;;
esac
has openssl || die "openssl is required to check the release signature"
has od || die "od is required"

sudo=
if [ "$system" = 1 ]; then
	bin_dir=/usr/local/bin
	share=/usr/local/share/sn46
	if [ "$(id -u)" != 0 ]; then
		has sudo || die "--system needs root or sudo"
		sudo=sudo
	fi
else
	bin_dir=${SN46_BIN_DIR:-$HOME/.local/bin}
	share=${XDG_DATA_HOME:-$HOME/.local/share}/sn46
fi

fetch() {
	if has curl; then
		curl -fsSL --proto '=https,file' --proto-redir '=https' -o "$2" "$1"
	elif has wget; then
		wget -q -O "$2" "$1"
	else
		die "curl or wget is required"
	fi
}

sha256() {
	if has sha256sum; then
		sha256sum "$1" | cut -d ' ' -f 1
	elif has shasum; then
		shasum -a 256 "$1" | cut -d ' ' -f 1
	else
		die "sha256sum or shasum is required"
	fi
}

# hex_to_file <hex> <file>: the bytes the lowercase hex spells (octal escapes through printf,
# which POSIX defines for every byte, zero included).
hex_to_file() {
	escapes=$(printf '%s' "$1" | awk '{
		if (length($0) % 2) exit 1
		for (i = 1; i < length($0); i += 2) {
			hi = index("0123456789abcdef", substr($0, i, 1)) - 1
			lo = index("0123456789abcdef", substr($0, i + 1, 1)) - 1
			if (hi < 0 || lo < 0) exit 1
			printf "\\%03o", hi * 16 + lo
		}
	}') || die "the release record is not hex"
	# shellcheck disable=SC2059 # the escapes are the format, by design
	printf "$escapes" >"$2"
}

# put <mode> <source> <destination>: installs the file unless an identical one is there.
changed=0
put() {
	if [ -f "$3" ] && [ ! -L "$3" ] && [ "$(sha256 "$2")" = "$($sudo sha256sum "$3" 2>/dev/null | cut -d ' ' -f 1)" ]; then
		say "unchanged  $3"
		return
	fi
	changed=1
	$sudo mkdir -p "$(dirname "$3")"
	$sudo cp "$2" "$3.sn46-new"
	$sudo chmod "$1" "$3.sn46-new"
	$sudo mv -f "$3.sn46-new" "$3"
	say "installed  $3"
}

# link <target> <link>: the link, replaced atomically (a file there before is replaced too).
link() {
	if [ -L "$2" ] && [ "$(readlink "$2")" = "$1" ]; then
		say "unchanged  $2 -> $1"
		return
	fi
	$sudo ln -sfn "$1" "$2.sn46-new"
	$sudo mv -fT "$2.sn46-new" "$2"
	say "linked     $2 -> $1"
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' INT TERM

if [ "$version" = latest ]; then base=$releases/latest/download; else base=$releases/download/$version; fi
pkg=sn46-validator-$target
asset=$pkg.tar.gz

say "downloading release $version from $base"
fetch "$base/RELEASE" "$tmp/RELEASE" || die "no RELEASE record in release $version (not signed yet?)"
fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS" || die "no SHA256SUMS in release $version"
fetch "$base/$asset" "$tmp/$asset" || die "no $asset in release $version"

# The record: two lines, its bytes and the root's signature over them, in hex.
record=$(sed -n 1p "$tmp/RELEASE")
signature=$(sed -n 2p "$tmp/RELEASE")
[ "${#signature}" = 128 ] || die "the RELEASE signature is not 64 bytes"
hex_to_file "$record" "$tmp/record.bin"
hex_to_file "$signature" "$tmp/record.sig"
printf '%s\n' "$root_pem" >"$tmp/root.pem"
openssl pkeyutl -verify -pubin -inkey "$tmp/root.pem" -rawin -in "$tmp/record.bin" \
	-sigfile "$tmp/record.sig" >/dev/null 2>&1 || die "the release record is not signed by the fleet root"
# Fields by offset: magic 0-7, kind 8, component 9, dev 10, version 11-14, git revision 15-34,
# not-before 35-38, artifact 39-70 (sha256 of SHA256SUMS).
bytes=$(od -An -v -tx1 "$tmp/record.bin" | tr -d ' \n')
field() { printf '%s' "$bytes" | cut -c "$(($1 * 2 + 1))-$((($1 + $2) * 2))"; }
[ "$(field 0 8)" = 534e343652454c31 ] || die "not a release record"
[ "$(field 8 3)" = 010100 ] || die "the record is not a validator release (a revocation or dev build?)"
release=$((0x$(field 11 4)))
rev=$(field 15 20)
[ "$(sha256 "$tmp/SHA256SUMS")" = "$(field 39 32)" ] || die "SHA256SUMS is not the one the record signs"
want=$(awk -v f="$asset" '$2 == f || $2 == "*" f { print $1 }' "$tmp/SHA256SUMS")
[ -n "$want" ] || die "$asset is not listed in SHA256SUMS"
[ "$(sha256 "$tmp/$asset")" = "$want" ] || die "sha256 mismatch for $asset"
say "signed by the root: release $release, revision $rev"

tar -xzf "$tmp/$asset" -C "$tmp"
for b in $binaries; do
	[ -f "$tmp/$pkg/$b" ] || die "$asset does not hold $b"
done
tag=$(cat "$tmp/$pkg/VERSION" 2>/dev/null || echo "$version")

if [ "$system" = 0 ]; then
	for b in sn46-signer sn46-audit; do put 755 "$tmp/$pkg/$b" "$bin_dir/$b"; done
	for unit in "$tmp/$pkg"/deploy/systemd/sn46-signer.service "$tmp/$pkg"/deploy/systemd/sn46-watchdog.service; do
		sed "s|@BINDIR@|$bin_dir|g" "$unit" >"$tmp/unit"
		put 644 "$tmp/unit" "$share/systemd/$(basename "$unit")"
	done
	for ex in signer audit; do
		put 644 "$tmp/$pkg/deploy/$ex.example.toml" "$share/$ex.example.toml"
	done
	say "sn46-validator $tag (release $release) is in $bin_dir"
	case ":$PATH:" in
	*":$bin_dir:"*) ;;
	*) say "note: $bin_dir is not on PATH; add it: export PATH=\"$bin_dir:\$PATH\"" ;;
	esac
	say "units and example configs are in $share; for a service install: --system"
	exit 0
fi

# The user the units run as, and the config directory only it (and root) can read.
if id sn46 >/dev/null 2>&1; then
	say "unchanged  user sn46"
else
	has useradd || die "useradd is required to create the sn46 user"
	nologin=$(command -v nologin || echo /usr/sbin/nologin)
	$sudo useradd --system --no-create-home --home-dir /var/lib/sn46 --shell "$nologin" sn46
	say "created    user sn46"
fi
$sudo mkdir -p /etc/sn46
$sudo chown root:sn46 /etc/sn46
$sudo chmod 750 /etc/sn46

# The version directory, as the updater makes it: binaries, then the meta file last. One that
# is there already is kept only when it is this release to the byte (its meta and every binary's
# digest against the bundle just verified): a directory left by a failed run, or changed since,
# is made again, never linked and started as it is.
dir=$opt/$release
meta="sn46-release 1
version $release
rev $rev"
for b in $binaries; do
	meta="$meta
$(sha256 "$tmp/$pkg/$b")  $b"
done
printf '%s\n' "$meta" >"$tmp/meta"
same=0
if [ "$(sha256 "$tmp/meta")" = "$($sudo sha256sum "$dir/.sn46-release" 2>/dev/null | cut -d ' ' -f 1)" ]; then
	same=1
	for b in $binaries; do
		[ ! -L "$dir/$b" ] && [ "$(sha256 "$tmp/$pkg/$b")" = "$($sudo sha256sum "$dir/$b" 2>/dev/null | cut -d ' ' -f 1)" ] || same=0
	done
fi
if [ "$same" = 1 ]; then
	say "unchanged  $dir"
else
	$sudo rm -rf "$dir.sn46-new" "$dir.sn46-old"
	$sudo mkdir -p "$dir.sn46-new"
	for b in $binaries; do
		$sudo cp "$tmp/$pkg/$b" "$dir.sn46-new/$b"
		$sudo chmod 755 "$dir.sn46-new/$b"
	done
	$sudo cp "$tmp/meta" "$dir.sn46-new/.sn46-release"
	$sudo chmod 644 "$dir.sn46-new/.sn46-release"
	$sudo chmod 755 "$opt" "$dir.sn46-new"
	if $sudo test -e "$dir" || $sudo test -L "$dir"; then
		$sudo mv -T "$dir" "$dir.sn46-old"
		$sudo mv -T "$dir.sn46-new" "$dir"
		$sudo rm -rf "$dir.sn46-old"
		say "replaced   $dir (it was not release $release as signed)"
	else
		$sudo mv -T "$dir.sn46-new" "$dir"
		say "installed  $dir"
	fi
fi
# The updater owns the install once it has a state: `current`, the command links and the units
# belong to the release it runs, and this release may be older or not published yet. Its
# directory is all this run adds: no link, unit, example or config is touched, nothing reloaded.
# As root: the state dir is root-only (0700), a plain test would not see the state.
if $sudo test -e /var/lib/sn46-updater/state; then
	say "the updater owns this install: only $dir was added, nothing else was changed"
	say "it takes release $release once control publishes it; units and links change with it"
	exit 0
fi
link "$release" "$opt/current"
$sudo mkdir -p "$opt/updater"
link "../$release" "$opt/updater/current"
# The updater's command runs the updater the timer runs (updater/current, switched on its own).
for b in $binaries; do
	case $b in
	sn46-updater) link "$opt/updater/current/$b" "$bin_dir/$b" ;;
	*) link "$opt/current/$b" "$bin_dir/$b" ;;
	esac
done

# With the hotkey: the signer's and the auditor's keys, made when missing and readable only by
# sn46, and the two deployment files from the release's examples with the hotkey and the public
# keys filled in. Only public keys are read back; a config that exists is never touched.
if [ -n "${SN46_HOTKEY:-}" ]; then
	case $SN46_HOTKEY in *[!A-Za-z0-9]*) die "SN46_HOTKEY is not an ss58 address" ;; esac
	for k in signer auditor; do
		key=/etc/sn46/$k.key
		if $sudo test -e "$key"; then
			say "unchanged  $key"
		else
			$sudo "$dir/sn46-signer" --new-key "$key" >/dev/null
			$sudo chown sn46:sn46 "$key"
			say "created    $key"
		fi
	done
	signer_pub=$($sudo "$dir/sn46-signer" --public-key /etc/sn46/signer.key)
	auditor_pub=$($sudo "$dir/sn46-signer" --public-key /etc/sn46/auditor.key)
	for c in signer audit; do
		if $sudo test -e "/etc/sn46/$c.toml"; then
			say "unchanged  /etc/sn46/$c.toml"
			continue
		fi
		sed -e "s|^validator_hotkey = .*|validator_hotkey = \"$SN46_HOTKEY\"|" \
			-e "s|^signer_public_key = .*|signer_public_key = \"$signer_pub\"|" \
			-e "s|^auditor_public_key = .*|auditor_public_key = \"$auditor_pub\"|" \
			"$tmp/$pkg/deploy/$c.example.toml" >"$tmp/$c.toml"
		put 640 "$tmp/$c.toml" "/etc/sn46/$c.toml"
		$sudo chown root:sn46 "/etc/sn46/$c.toml"
	done
fi

units_changed=0
for unit in "$tmp/$pkg"/deploy/systemd/*; do
	[ -f "$unit" ] || continue
	sed "s|@BINDIR@|$bin_dir|g" "$unit" >"$tmp/unit"
	changed=0
	put 644 "$tmp/unit" "/etc/systemd/system/$(basename "$unit")"
	[ "$changed" = 0 ] || units_changed=1
done
for ex in "$tmp/$pkg"/deploy/*.example.toml; do
	[ -f "$ex" ] || continue
	put 644 "$ex" "/etc/sn46/$(basename "$ex")"
done
if [ "$units_changed" = 1 ] && has systemctl && [ -d /run/systemd/system ]; then
	$sudo systemctl daemon-reload
	say "systemd reloaded; no unit was enabled or started"
fi
for u in sn46-signer sn46-watchdog; do
	if has systemctl && systemctl is-active --quiet "$u" 2>/dev/null; then
		say "$u runs what it started with; it takes $release at: sudo systemctl restart $u"
	fi
done

say "sn46-validator $tag (release $release) is installed"
$sudo test -e /etc/sn46/signer.toml ||
	say "next: run again with SN46_HOTKEY=<ss58>, or write signer.toml and audit.toml from the examples"
$sudo test -e /etc/sn46/hotkey.uri ||
	say "next: the hotkey's secret URI in /etc/sn46/hotkey.uri (sn46:sn46, 0600)"
say "then: sudo systemctl enable --now sn46-signer sn46-updater.timer (docs/OPERATOR.md)"
