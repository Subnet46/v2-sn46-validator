# sn46-validator

The SN46 validator: every epoch it closes the settled work into a signed summary, turns it into a
weight row, has an independent auditor check that row, and submits it; when anything is in doubt
the row is the burn row.

- `sn46-signer --role primary`: closes, audits, submits and settles every epoch.
- `sn46-signer --role watchdog`: on a second machine, writes the burn row when the primary is silent
  near the end of an epoch.
- `sn46-audit`: the independent auditor; the signer runs it once per epoch.

Both read and write the SN46 ledger through control's ledger endpoint over HTTPS
(`crates/sn46-endpoint`), each with its own key bound to the validator hotkey; a validator holds
no database login.

## Install and run

```sh
curl -fsSL https://raw.githubusercontent.com/Subnet46/v2-sn46-validator/dev/install.sh |
  SN46_HOTKEY=<the validator hotkey's ss58> sh -s -- --system
```

Linux, x86_64 or aarch64, with systemd. The installer takes only a release whose record the fleet
root signed. `--system` unpacks it under `/opt/sn46/validator` with links in `/usr/local/bin`,
creates the `sn46` user, the two keys and `/etc/sn46/signer.toml` and `audit.toml` (when missing),
and installs the `sn46-signer`, `sn46-watchdog` and `sn46-updater` units; it enables nothing.
Without `--system` it installs into `~/.local/bin` and `~/.local/share/sn46`, with no updater.

**[docs/OPERATOR.md](docs/OPERATOR.md)** has the rest: what you need (a hotkey with a validator
permit on SN46 and a host; nothing from us), keys, every config field, starting, logs and health,
updating (`sn46-updater.timer` keeps the host on the newest signed release and rolls a failing
one back), and the watchdog.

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
