# sn46-chain

The chain as the signer and the watchdog use it: `ChainClient`, with the subxt client
(`live::LiveChain`, generated from `metadata/spec-497.scale`) and an in-memory fake
(`fake::FakeChain`) of the spec-497 rules. Commit-reveal v4 in `reveal`.

## The local chain harness

Tests that need a chain run against `sn46-localnet`, a local `subtensor-localnet` container
(spec 497, fast blocks of about 0.31 s, live drand, so it needs internet). It is started and set up
by the workspace tooling in `v2/scripts/v2-chain/` (Python, test tooling only):

```sh
scripts/v2-chain/localnet.sh up 60        # start and set up the test subnet, tempo 60 (default 360)
scripts/v2-chain/localnet.sh cr on        # commit-reveal on (mode A); `cr off` for mode B
scripts/v2-chain/localnet.sh status
scripts/v2-chain/localnet.sh down
```

- RPC: `ws://127.0.0.1:19944` (also 19945). Local endpoints only: the tooling refuses any other.
- State: `scripts/v2-chain/state.json`, with the netuid, tempo, mode, owner coldkey, burn UID and,
  per account, the SS58 hotkey and coldkey, the dev URIs and the UID.
- Accounts (public dev keys, each under its own coldkey):

| name | coldkey | hotkey | role |
|---|---|---|---|
| owner | `//Alice` | `//Alice//ownerhot` | subnet owner, UID 0 = the burn UID; `//Alice` is also sudo |
| validator | `//Ferdie` | `//Ferdie//val1` | our validator (10,000 TAO): the signer and the watchdog |
| other | `//Eve` | `//Eve//val2` | a second validator (1,000 TAO), for stake-share cases |
| m1, m2, m3 | `//Bob`, `//Charlie`, `//Dave` | `//Bob//m1`, ... | miners |

Run the live tests with the harness up:

```sh
export SN46_LOCALNET_URL=ws://127.0.0.1:19944
export SN46_LOCALNET_STATE=$HOME/Code/SN46/v2/scripts/v2-chain/state.json
cargo test -p sn46-chain                   # live and harness tests; live_reveal needs `cr on`
```

Without the two variables the live tests print SKIPPED and pass, so `cargo test` works anywhere.

## Facts this crate relies on (observed on the local chain, 30 Nov)

- The next epoch is `LastEpochBlock + tempo`, not the older modular rule.
- Commit-reveal reveals at the first boundary after the commit, only if the drand round is stored
  by then; otherwise the commit is dropped with no event one epoch later.
- subxt must be generated from metadata V16 (`state_call Metadata_metadata_at_version`), not the
  V14 of `state_getMetadata`, or the start-up check refuses the node it was made from.
