# sn46-validator

The SN46 validator: every epoch it closes the settled work into a signed summary, turns it into a
weight row, has an independent auditor check that row, and submits it; when anything is in doubt
the row is the burn row.

- `sn46-signer --role primary`: closes, audits, submits and settles every epoch.
- `sn46-signer --role watchdog`: on a second machine, writes the burn row when the primary is silent
  near the end of an epoch.
- `sn46-audit`: the independent auditor; the signer runs it once per epoch.

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/Subnet46/v2-sn46-validator/dev/install.sh | sh -s -- --system
```

With `--system` it puts the binaries in `/usr/local/bin`, the systemd units (`sn46-signer`,
`sn46-watchdog`) in `/etc/systemd/system` and the example configs in `/etc/sn46/*.example.toml`,
using sudo. It never enables or starts a unit and never writes a real config. Without `--system` it
installs into `~/.local/bin` and `~/.local/share/sn46`. Linux, x86_64 or aarch64; the download is
checked against the release's `SHA256SUMS`. `SN46_VERSION=v0.1.0` picks a release; running it again
upgrades and tells you which running units to restart.

## Run

1. A system user: `sudo useradd --system --no-create-home sn46`.
2. Keys, each in its own file under `/etc/sn46`, owned by `sn46`, mode 600: the validator hotkey's
   secret URI (`hotkey.uri`), the signer's ed25519 seed (`signer.key`) and the auditor's
   (`auditor.key`), 64 hex each.
3. Configs: copy `signer.example.toml` to `signer.toml` and `audit.example.toml` to `audit.toml`
   and fill them in (ledger URL, chain, netuid, your hotkey, the two public keys).
4. Start: `sudo systemctl enable --now sn46-signer`; logs with `journalctl -u sn46-signer`.
5. Watchdog, on a second machine: the same install, copies of `signer.toml` (as `watchdog.toml`)
   and `hotkey.uri`, then `sudo systemctl enable --now sn46-watchdog`. It reads no database.

## Configuration

One TOML deployment file per process (`deploy/signer.example.toml` lists every field):
`ledger_url`, `chain_url`, `network` (`finney`, `test` or `local`), `netuid`, `burn_uid`,
`units_per_alpha`, `validator_hotkey`, `signer_public_key`, `auditor_public_key`, `key_file`, and
for the signer `hotkey_uri_file`, `audit_bin`, `audit_config`. Keys are never read from the config
itself, only from the files it names, and never printed.

## Build from source

Rust 1.98 or later:

```sh
git clone https://github.com/Subnet46/v2-sn46-validator && cd v2-sn46-validator
# the libraries are pinned by ssh URL; without GitHub ssh keys, read them over https:
export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=url.https://github.com/.insteadOf \
  GIT_CONFIG_VALUE_0=ssh://git@github.com/
cargo build --release --locked -p sn46-signer -p sn46-audit   # target/release/
```

Libraries, each its own repo: `v2-sn46-payout` (weight rows and their audit), `v2-sn46-chain` (the
chain client), `v2-sn46-epoch` (what an epoch close reads), `v2-sn46-ledger` (the ledger's schema),
`v2-sn46-wallet`, `v2-sn46-shared` (types, logs, the signed hop; house style in its `STYLE.md`).
