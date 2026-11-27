# sn46-validator

Closes epochs and sets weights: builds the epoch summary from settled work, turns it into a weight
row, audits it independently and submits it, with the burn row as the default. Pure cores so far:

- `crates/sn46-payout`: rows for Yuma and null consensus, carried balances, summary build and audit.

Depends on `../sn46-shared` (by path until the repos have remotes). Style: `../sn46-shared/STYLE.md`.
Checks: `../scripts/check-rust-quality.py --repos sn46-validator`. Plan: `../PLAN.md`, part 7.
