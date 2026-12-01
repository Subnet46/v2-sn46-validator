# sn46-validator

Closes epochs and sets weights: builds the epoch summary from settled work, turns it into a weight
row, audits it independently and submits it, with the burn row as the default.

- `crates/sn46-signer`: the signer binary. `crates/sn46-audit`: the independent auditor binary.

Libraries (ADR 0023) are their own repos, pinned by git revision in each crate's `Cargo.toml`:
- `Subnet46/v2-sn46-payout`: rows for Yuma and null consensus, carried balances, summary build and audit.
- `Subnet46/v2-sn46-chain`: the chain client and its metagraph.
- `Subnet46/v2-sn46-epoch`: what an epoch close reads, shared by the signer and the auditor.
- `Subnet46/v2-sn46-ledger`: the ledger's schema and epoch watermark.
- `Subnet46/v2-sn46-shared`: types, log, hop. Style: sn46-shared's `STYLE.md`.

Checks: `../scripts/check-rust-quality.py --repos sn46-validator`. Plan: `../PLAN.md`, part 7.
