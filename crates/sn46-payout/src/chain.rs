//! What the chain does with a row, as arithmetic: the model our rows are checked against.
//!
//! From experiment B (observed on a local spec-497 chain):
//! - Yuma stores the row max-upscaled: each entry becomes `round(w x 65,535 / largest)`, halves up
//!   (`[10, 54, 27, 9]` was stored as `[12136, 65535, 32768, 10923]`). Null stores it raw.
//! - Either way a miner is paid `pool x W / sum(W)` over the stored row. Observed credits were
//!   within 7 rao of that figure, so this model is exact to the weight and approximate to a few
//!   rao: settlement uses what the chain credited, never this prediction.
//! - A row whose stored weights are all zero is not paid by weight at all (Yuma pays stakers, Null
//!   pays every UID equally). Here that is `None`.

use sn46_types::epoch::ConsensusMode;
use sn46_types::ids::Uid;
use sn46_types::units::Units;

use crate::WEIGHT_MAX;
use sn46_types::epoch::WeightRow;

const RAO_PER_ALPHA: u128 = 1_000_000_000;

/// The chain's max-upscale: the largest entry becomes 65,535 and the others keep their ratio to
/// it, rounded to the nearest weight with halves up. All zeros stay all zeros.
pub fn max_upscale(weights: &[u16]) -> Vec<u16> {
    let largest = u64::from(weights.iter().copied().max().unwrap_or(0));
    if largest == 0 {
        return weights.to_vec();
    }
    let top = u64::from(WEIGHT_MAX);
    let scaled: Vec<u16> = weights
        .iter()
        .map(|weight| {
            // round(w x top / largest) = floor((2 x w x top + largest) / (2 x largest))
            let doubled = u64::from(*weight).saturating_mul(top).saturating_mul(2);
            let rounded = doubled.saturating_add(largest).checked_div(largest.saturating_mul(2));
            u16::try_from(rounded.unwrap_or(0)).unwrap_or(WEIGHT_MAX)
        })
        .collect();
    debug_assert_eq!(scaled.len(), weights.len());
    debug_assert_eq!(scaled.iter().copied().max(), Some(WEIGHT_MAX));
    scaled
}

/// The weights the chain keeps for a submitted row.
pub fn stored(mode: ConsensusMode, weights: &[u16]) -> Vec<u16> {
    match mode {
        ConsensusMode::Yuma => max_upscale(weights),
        ConsensusMode::Null => weights.to_vec(),
    }
}

/// `pool x w / sum(w)` for each weight, rounded down. `None` for a row with nothing in it: the
/// chain does not pay such a row by weight.
pub fn apportion(pool: u64, weights: &[u16]) -> Option<Vec<u64>> {
    let sum = weights.iter().fold(0u128, |sum, weight| sum.saturating_add(u128::from(*weight)));
    if sum == 0 {
        return None;
    }
    let paid: Vec<u64> = weights
        .iter()
        .map(|weight| {
            // 64 bits times 16 bits fits; the quotient is at most the pool.
            let share = u128::from(pool).saturating_mul(u128::from(*weight)).checked_div(sum);
            u64::try_from(share.unwrap_or(0)).unwrap_or(u64::MAX)
        })
        .collect();
    debug_assert_eq!(paid.len(), weights.len());
    debug_assert!(
        paid.iter().fold(0u128, |total, share| total.saturating_add(u128::from(*share)))
            <= u128::from(pool),
        "rounding down never pays out more than the pool"
    );
    Some(paid)
}

/// What a row pays out of a pool, in the pool's own unit (alpha rao on chain).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Realised {
    /// One per row entry, same order.
    pub miners: Vec<(Uid, u64)>,
    /// The burn entry's share.
    pub burned: u64,
    /// What integer division left over. The chain's own remainder differs by a few rao.
    pub dust: u64,
}

impl Realised {
    /// The share of one UID: zero when it is not in the row.
    pub fn paid_to(&self, uid: Uid) -> u64 {
        let found = self.miners.binary_search_by_key(&uid, |(entry, _)| *entry);
        found.ok().and_then(|at| self.miners.get(at)).map_or(0, |(_, share)| *share)
    }
    /// Everything adds up to the pool.
    pub fn debug_check(&self, pool: u64) {
        let miners =
            self.miners.iter().fold(0u128, |sum, (_, share)| sum.saturating_add((*share).into()));
        let total = miners.saturating_add(self.burned.into()).saturating_add(self.dust.into());
        debug_assert_eq!(total, u128::from(pool), "paid plus burned plus dust is the pool");
        debug_assert!(self.miners.is_sorted_by(|a, b| a.0 < b.0));
    }
}

/// A row as submitted, before the chain has looked at it. Unlike `WeightRow` its weights may be
/// anything: all zero, summing to anything, largest entry anywhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Submitted<'a> {
    pub mode: ConsensusMode,
    /// Sorted by UID.
    pub entries: &'a [(Uid, u16)],
    pub burn: (Uid, u16),
}

/// What the chain pays for any submitted row: store it as the mode says, then apportion.
/// `None` when the stored row is all zero.
pub fn realised_raw(submitted: &Submitted<'_>, pool: u64) -> Option<Realised> {
    debug_assert!(submitted.entries.is_sorted_by(|a, b| a.0 < b.0));
    let mut weights: Vec<u16> = submitted.entries.iter().map(|(_, weight)| *weight).collect();
    weights.push(submitted.burn.1);
    let shares = apportion(pool, &stored(submitted.mode, &weights))?;
    let (burned, miner_shares) = shares.split_last()?;
    let miners: Vec<(Uid, u64)> =
        submitted.entries.iter().map(|(uid, _)| *uid).zip(miner_shares.iter().copied()).collect();
    let paid = shares.iter().fold(0u64, |total, share| total.saturating_add(*share));
    let realised = Realised { miners, burned: *burned, dust: pool.saturating_sub(paid) };
    realised.debug_check(pool);
    Some(realised)
}

/// What one of our rows pays out of a pool. Never `None`: a `WeightRow` is never empty.
pub fn realised(row: &WeightRow, pool: u64) -> Realised {
    row.debug_check();
    let submitted = Submitted { mode: row.mode(), entries: row.entries(), burn: row.burn() };
    let all_burned = Realised { miners: Vec::new(), burned: pool, dust: 0 };
    let realised = realised_raw(&submitted, pool);
    debug_assert!(realised.is_some(), "a WeightRow always has weight in it");
    realised.unwrap_or(all_burned)
}

/// What an amount of alpha is worth at a price, rounded down, saturating at `u64::MAX`.
pub fn value(alpha_rao: u64, units_per_alpha: u64) -> Units {
    let product = u128::from(alpha_rao).saturating_mul(u128::from(units_per_alpha));
    let units = product.checked_div(RAO_PER_ALPHA).unwrap_or(0);
    debug_assert!(alpha_rao > 0 || units == 0);
    debug_assert!(units_per_alpha > 0 || units == 0);
    Units::new(u64::try_from(units).unwrap_or(u64::MAX))
}
