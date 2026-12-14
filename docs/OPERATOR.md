# Running the SN46 validator

This guide takes a validator operator from a fresh Linux host to a running `sn46-signer`. What the
validator does is in the [README](../README.md): every epoch it closes the settled work into a
signed summary, has the independent auditor check the weight row built from it, and submits that
row; when anything is in doubt it submits the burn row.

## 1. What you need

- **A hotkey with a validator permit on SN46.** The hotkey must be registered on netuid 46 and hold
  a validator permit (enough stake to be among the subnet's permitted validators). The signer checks
  this when it starts and refuses to run otherwise, before it writes anything to the chain.
- **A host.** Linux on x86_64 or aarch64 with systemd, glibc 2.35 or newer (Ubuntu 22.04 and 24.04
  are tested), and outbound access to a subtensor node (`wss://entrypoint-finney.opentensor.ai:443`
  by default) and to the ledger endpoint (HTTPS). It serves nothing: no port needs to be open. A second host for
  the watchdog is recommended (section 7).
- **Nothing from us.** The settlements the validator pays for live in the SN46 ledger, which the
  validator reads and writes through our ledger endpoint, `https://control.instantnetwork.ai`, over
  HTTPS. There is no database login, password or private link to ask for: the endpoint serves a
  hotkey that holds a validator permit on netuid 46, and each validator sees its own summaries,
  verdicts and payouts. At every start the signer tells the endpoint, in a message your hotkey
  signs, which two keys speak for it (section 3):

  | process | key | what the endpoint takes from it |
  |---|---|---|
  | `sn46-signer` | `signer.key` | reads; its epoch summaries, payout lines and commit journal |
  | `sn46-audit` | `auditor.key` | reads; its audit verdicts only |

  Requests are signed with those keys and carry the time: keep the host's clock within a minute
  of real time (NTP). The endpoint answers up to 600 requests a minute per hotkey; an epoch takes
  a few dozen.

## 2. Install

```sh
curl -fsSL https://raw.githubusercontent.com/Subnet46/v2-sn46-validator/dev/install.sh |
  SN46_HOTKEY=<the validator hotkey's ss58> sh -s -- --system
```

The installer downloads the latest release and checks it before anything from it runs: the
release's `RELEASE` record must carry the fleet root's signature (the key is in the script and in
the updater), the record names the sha256 of `SHA256SUMS`, and `SHA256SUMS` names the tarball's.
Then, with `--system` (using sudo), it:

- unpacks the release into `/opt/sn46/validator/<release number>/`, points the `current` link at
  it and `/usr/local/bin/sn46-signer`, `sn46-audit` and `sn46-updater` into it;
- creates the `sn46` system user the services run as (no login, no home);
- creates `/etc/sn46` as `root:sn46`, mode `0750`, with the example configs in it;
- installs the units `sn46-signer.service`, `sn46-watchdog.service`, `sn46-updater.service`,
  `sn46-updater-fallback.service` and `sn46-updater.timer` in `/etc/systemd/system`;
- with `SN46_HOTKEY`, each only when missing: makes `signer.key` and `auditor.key` (section 3) and
  writes `signer.toml` and `audit.toml` from the examples with the hotkey and the two public keys
  filled in (section 4). Without `SN46_HOTKEY` it writes no key and no config.

It never enables or starts a unit and never touches a config or key that exists. Running it again
is safe: it changes only what differs and says so. `sn46-signer --version` names the installed
release. A host installed before the updater existed is moved to this layout by the same command
(its binaries in `/usr/local/bin` become links); restart the units afterwards, as it says.

## 3. Keys

Each key lives in its own file in `/etc/sn46`, owned by `sn46`, mode `0600`. No key is ever read
from a config file or printed.

The installer made `signer.key` and `auditor.key` when it was given `SN46_HOTKEY`. The hotkey's
secret is the one file to write by hand:

```sh
sudo install -o sn46 -g sn46 -m 600 /dev/null /etc/sn46/hotkey.uri
sudoedit /etc/sn46/hotkey.uri                      # the validator hotkey's secret, see below
```

Without `SN46_HOTKEY`, make the two keys yourself and put their public keys in both configs:

```sh
sudo sn46-signer --new-key /etc/sn46/signer.key    # prints the public key: signer_public_key
sudo sn46-signer --new-key /etc/sn46/auditor.key   # prints the public key: auditor_public_key
sudo chown sn46:sn46 /etc/sn46/signer.key /etc/sn46/auditor.key
```

- `signer.key` signs the epoch summaries; `auditor.key` signs the audit verdicts; each also signs
  its process's requests to the ledger endpoint. Each is a fresh ed25519 seed (64 hex), and the
  two must differ. `sn46-signer --public-key <file>` prints a seed's public key again. New keys
  take effect at the signer's next start, when it binds them to your hotkey.
- `hotkey.uri` is your validator hotkey as a secret URI, on one line: either its mnemonic phrase
  or its seed as `0x` followed by 64 hex. In a btcli wallet these are the `secretPhrase` and
  `secretSeed` fields of `~/.bittensor/wallets/<wallet>/hotkeys/<hotkey>`. The coldkey is never
  needed.

## 4. Configuration

Write the two deployment files from the examples, readable by `sn46` and not by other users:

```sh
sudo cp /etc/sn46/signer.example.toml /etc/sn46/signer.toml
sudo cp /etc/sn46/audit.example.toml /etc/sn46/audit.toml
sudo chown root:sn46 /etc/sn46/signer.toml /etc/sn46/audit.toml
sudo chmod 640 /etc/sn46/signer.toml /etc/sn46/audit.toml
sudoedit /etc/sn46/signer.toml /etc/sn46/audit.toml
```

Both files have the same fields; `audit.toml` leaves out the last four of the table. An unknown
field is an error: a file from an older release that still has `units_per_alpha` is refused at
start, so delete that line when you upgrade.

| field | value |
|---|---|
| `ledger_url` | `https://control.instantnetwork.ai`: our ledger endpoint, the same in both files. It is an `https://` address, not a database: a `postgres://` URL from an older release is refused at start, and so is plain `http://` to any host but this one |
| `chain_url` | a subtensor node: `wss://entrypoint-finney.opentensor.ai:443`, or your own finney node |
| `network` | `finney` (mainnet); `test` and `local` exist for our test chains |
| `netuid` | `46` |
| `burn_uid` | `238`: the UID that receives the weight the burn row gives. It must be a UID the chain burns: the subnet owner hotkey's, or another hotkey of the owner's coldkey. On SN46 that is the validator's own UID 238, which is allowed only because its hotkey is `SubnetOwnerHotkey[46]` (the chain keeps the owner's self-weight and burns it). Any other UID is refused at start with exit 78 |
| `tao_price_url` | leave it out: CoinGecko's TAO/USD price. The pool is valued at the chain's moving alpha price (`SubnetMovingPrice`) times this quote; the auditor asks for its own and fails a summary priced more than 5% away. The host needs outbound HTTPS to it |
| `tao_usd_fallback_cents` | `signer.toml` only, optional: the TAO/USD quote in cents until the first one arrives. Without it, closes fail (burn row) until the price source answers |
| `validator_hotkey` | your validator hotkey's ss58 address; it must be the hotkey in `hotkey.uri` |
| `signer_public_key` | what `--new-key signer.key` printed |
| `auditor_public_key` | what `--new-key auditor.key` printed |
| `key_file` | `/etc/sn46/signer.key` in `signer.toml`, `/etc/sn46/auditor.key` in `audit.toml`; each must be the seed of the public key the file names for it |
| `hotkey_uri_file` | `/etc/sn46/hotkey.uri` (signer and watchdog) |
| `audit_bin` | `/usr/local/bin/sn46-audit`: the auditor the signer runs once per epoch |
| `audit_config` | `/etc/sn46/audit.toml` |
| `chain_checks` | `strict`: every runtime item the validator reads or writes must be as this release knows it; chain upgrades that leave them alone need nothing. Leave it; `localnet` is for our test chains and a release build refuses it |

## 5. Start, logs and health

```sh
sudo systemctl enable --now sn46-signer
journalctl -u sn46-signer -f
systemctl status sn46-signer
```

At start the signer reads its files, binds its two keys to your hotkey at the ledger endpoint,
connects to the node and checks your hotkey on netuid 46. Then it ticks every two seconds: at each epoch boundary it closes
the epoch, runs the auditor and submits the row. Lines to expect:

| line | meaning |
|---|---|
| `chain checks mode ... mode=strict` | connecting to the node |
| `epoch closed`, `weights set` | the normal epoch |
| `burn row restored`, `dead man row` | the burn row went out (a failure, or the watchdog) |
| `chain unavailable detail=...` | a tick failed; the detail names what failed (the node, the ledger, the auditor). It retries by itself |
| `epoch close waiting ... why=ledger_endpoint` | the ledger endpoint is out of reach; the burn row stays and the close is made when it answers, over everything settled meanwhile |
| `epoch close waiting ... why=watermark` | the endpoint has not recorded the epoch's end yet; the close follows within seconds |
| `sn46-signer: binding the keys at the ledger endpoint: ...` | the endpoint did not take the keys at start; the signer keeps running with the burn row and tries again every tick. Status 401: the host's clock is off; 403: the hotkey holds no validator permit; 409: another signer runs with this hotkey |
| `sn46-signer: ledger_url: ...` | the first read through the endpoint failed; the signer keeps running and retries |

The unit restarts the signer after a crash or an unreachable node. It does **not** restart it when
the exit status is `78`: that means something only you can fix, and the last journal line says
what. Fix it, then `sudo systemctl restart sn46-signer`. The usual ones:

- `cannot read the deployment file`, `key file ...`, `hotkey_uri_file ...`: a missing file or wrong
  permissions (the files must be readable by `sn46`);
- `ledger_url: not the URL of a ledger endpoint`: the field still holds a database URL, or one
  that is not `https://host` (the message says which; it never repeats the URL);
- `key_file ... is not the key signer_public_key names`: the seed and the public key in the file
  do not belong together;
- `hotkey_uri_file holds the hotkey X, but validator_hotkey is Y`: the two do not match;
- `is not registered on netuid 46`, `has no validator permit`: register or stake, then restart;
- `runtime spec N changed <item> ...`: a chain upgrade changed something the validator uses; update the validator (section 6) once a release for that runtime is out.

Healthy means `systemctl is-active sn46-signer` answers `active` and the journal shows `weights
set` once per epoch (360 blocks, about 72 minutes, on mainnet).

## 6. Updating

```sh
sudo systemctl enable --now sn46-updater.timer
journalctl -u sn46-updater -f
```

With the timer on, `sn46-updater` runs once a minute as root and keeps the host on the newest
release the fleet root signed:

- it reads the release records from control and takes only those the root signed; a record's
  release is downloaded, checked against the record (`SHA256SUMS`, then every binary) and unpacked
  beside the running one. Hosts take a release at their own offset within two hours of its
  `not_before` (`spread_secs`);
- before a switch, and again before every restart a later round makes for it, the new release's
  own `--check` reads this host's configs and keys. If it refuses them, nothing is restarted: the
  journal says so every round until the config changes. `signer.toml` must name the auditor's
  file (`audit_config`): without it no auditor can be checked and no release is taken. The
  two files must name the same `validator_hotkey`, `signer_public_key` and
  `auditor_public_key`: a key rotated in one file only is refused the same way
  (`blocked-config`), so rotate a key in both files at once;
- the signer is restarted only between ticks, under its round lock, never while a close is pending
  or a row waits to be sent; the watchdog follows once the signer has passed, under the same
  rules. A unit systemd holds as `failed` (a release that could not start, say after a runtime
  upgrade it was not made for) is restarted onto a newer release without waiting for a report,
  and so is a signer that runs but says the chain's runtime left its release behind
  (`runtime spec N changed ...` in its journal): it cannot close anything, so there is nothing
  to interrupt. A unit disabled while a switch waits for it, or while it is judged, is left
  alone;
- a restart that is followed by no report at all (the new release hangs in its start) is given
  22 minutes, then the release is left like any that fails; so is a start the updater did not
  ask for (a reboot just after the switch, or the unit restarting on its own);
- a release that writes a newer data format is never left for one that cannot read it, from
  the moment `current` names it: if it then fails, the updater stops and says `stuck` until a
  release that reads the format is published;
- the new release is then judged on the report it writes in `/run/sn46-signer/report`: an `ok` tick
  within 22 minutes of the restart, then one epoch boundary it decides itself, with the close, the
  audit and the send all `ok` (a row that reads back from the chain as another one is a failed
  send). A tick that only waits passes nothing, nor does a boundary whose send reads `unsent`
  (its row closed after its send window, or was not planned again at a start in mode A; the
  signer logs `SendFailed` for it): the next boundary decides. Ticks that fail without a break for over two
  minutes (a node blip or a reconnect does not; a node that stays away that long while a release
  is judged sends it back), a tick past 20 minutes twice,
  silence, a failed close, audit or send, or no boundary decided within one
  epoch and 42 minutes of the restart: the release is left for the one before and never taken
  again on this host;
- a release the root revoked is left at once, for the newest one not revoked;
- the updater updates itself last, after the new one passed its self-test; if it then fails,
  `sn46-updater-fallback` puts the previous updater back. A revoked updater is never kept as
  that previous one, and the updater is not replaced while the one it runs cannot be kept.

`/etc/sn46/updater.example.toml` lists its settings; none is needed. `sudo sn46-updater --now`
runs a round by hand and skips the spread. Its state is `/var/lib/sn46-updater/state` (root only,
not a setting: the installer reads it there to know the updater owns the install): the phase, and
the versions that failed here or were revoked. It never reads a key: the unit hides the key files
from it.

Without the timer nothing updates by itself: run the installer again, with `SN46_VERSION` naming a
release from <https://github.com/Subnet46/v2-sn46-validator/releases> (or nothing for the latest),
then `sudo systemctl restart sn46-signer`. Do not mix the two: once the updater has a state it owns
the install, and the installer then only adds the release's directory: no link, unit, example,
key or config is touched and systemd is not reloaded.

## 7. The watchdog

The chain keeps paying the last row a validator set until a new one replaces it, so a dead signer
would leave its last real row paying. The watchdog guards against that: on a **second machine** it
watches the chain, and when the primary has written nothing by near the end of an epoch it writes
the burn row with your hotkey. It can only ever write the burn row, reads no ledger and binds no
key.

On the second machine:

1. Install with `--system` as in section 2.
2. Copy `hotkey.uri` (owner `sn46`, mode `0600`) and `signer.toml`, saved as
   `/etc/sn46/watchdog.toml` (`root:sn46`, mode `0640`). The ledger, auditor and key fields are read
   but not used; the hotkey must be the same.
3. `sudo systemctl enable --now sn46-watchdog`, then `journalctl -u sn46-watchdog -f`: a heartbeat
   line every few seconds says how many blocks ago it last saw the primary write.

Never run a second primary signer with the same hotkey: one signer per hotkey, plus its watchdog.
The ledger endpoint follows the keys of the signer that started last.
