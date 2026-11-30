//! DRAFT: from what miners are owed to a weight row, and back to their balances. Pure functions
//! over the `sn46-types` vocabulary: no I/O, no clock, no floats.
//!
//! The rules (experiments B and C, campaign `v2-prototype-20261126`, and the corner cases in
//! `corner-cases-payout.md`):
//!
//! - **A row is an apportionment.** Each payable claim `c` has the exact share `c / D` of the pool,
//!   `D = max(total claims, pool)`. For a row summing to `S` a miner gets `floor(c x S / D)`
//!   weights. When the pool is short the lost fractions are handed back by largest remainder, never
//!   past `c x S / pool`. Whatever is left is the burn weight.
//! - **No rounding can pay past a claim.** Every weight satisfies `w x pool <= c x S` exactly, so
//!   `pool x w / S` is at most the claim whichever way the chain rounds.
//! - **Rows are built max-upscaled** (largest entry 65,535) in both modes (decision P1): Yuma's own
//!   rescale is then the identity, and Null, which stores the row as sent, pays at the finer step.
//! - **Never empty.** Nothing payable, a pool worth nothing, or every weight rounding to zero all
//!   give the all-burn row.
//! - **A balance never goes negative.** What the chain credits above a claim is the miner's to keep
//!   and is reported, not carried as a debt (decision: refunds are on us, no clawback).
//!
//! Reading order: [`row`], [`chain`], [`carry`], [`summary`], [`submit`].

pub mod carry;
pub mod chain;
pub mod row;
pub mod submit;
pub mod summary;
pub mod wide;

/// The largest single weight: the largest entry of every row.
pub const WEIGHT_MAX: u16 = u16::MAX;

/// The most payees one row may carry. The chain allows at most 4,096 UIDs on a subnet; SN46 has
/// 256 today.
pub const PAYEES_MAX: usize = sn46_types::epoch::ROW_PAYEES_MAX;

/// The most lines one summary may carry. More than the payees, because a miner who has left the
/// subnet keeps a line for as long as a balance is owed; only lines of registered hotkeys reach
/// the row, so a long tail of stale balances never stops a row from being built. A ledger that
/// outgrows this must settle stale balances in cash first (open question in the findings).
/// The parser's own bound (`EpochSummary::parse`), not a copy of it: what is built must parse.
pub const LINES_MAX: usize = sn46_types::epoch::SUMMARY_LINES_MAX;

/// The most model lines one miner may have in one epoch (models times rate versions); the
/// parser's bound.
pub const MODEL_LINES_MAX: usize = sn46_types::epoch::SUMMARY_MODEL_LINES_MAX;

/// The most rate cards one epoch may cite: every model times every rate version still owed. A
/// bound, so the lookup table a summary is checked against stays small.
pub const RATES_MAX: usize = 4_096;

sn46_types::static_check!(PAYEES_MAX < WEIGHT_MAX as usize, "the rounding residue fits a weight");
sn46_types::static_check!(RATES_MAX >= MODEL_LINES_MAX, "one miner's lines can each cite a card");
sn46_types::static_check!(LINES_MAX >= PAYEES_MAX, "every registered hotkey can have a line");
sn46_types::static_check!(
    sn46_types::epoch::WEIGHT_TOP == WEIGHT_MAX,
    "rows are sn46-types WeightRows: the same top weight"
);
