//! Claims and a pool in, a row out.
//!
//! One formula serves both consensus modes and both regimes (pool covers the claims, pool is
//! short). With `D = max(total claims, pool)` a claim `c` has the exact share `c / D` of the pool
//! and the burn has the rest. A row summing to `S` gives a miner `floor(c x S / D)`, and `S` is
//! chosen so that the largest entry, miner or burn, is exactly 65,535 (decision P1, both modes):
//!
//! - Yuma: the chain's max-upscale then leaves the row as it is (`chain::max_upscale` simulates
//!   it).
//! - Null: the row is stored as sent and paid `pool x w / S`; a sum above 65,535 makes the step
//!   finer whenever miners, not the burn, dominate the row.
//!
//! The weight step is one 65,535th of the largest entry, not of the whole pool.

use sn46_types::epoch::{ConsensusMode, Pool, WeightRow};
use sn46_types::ids::Uid;
use sn46_types::units::Owed;

use crate::{PAYEES_MAX, WEIGHT_MAX};

/// The largest weight, widened once.
const TOP: u128 = WEIGHT_MAX as u128;
const RAO_PER_ALPHA: u128 = 1_000_000_000;
/// Halvings of a range below 2^115 (see `Shares::scaled`): more than enough, and a bound.
const BISECT_STEPS_MAX: u32 = 128;

sn46_types::static_check!(BISECT_STEPS_MAX >= 115, "the bisection range is below 2^115");

/// What one UID is owed in total when the row is built: carried balance plus this epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Claim {
    pub uid: Uid,
    pub amount: Owed,
}

/// Everything a row depends on, by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RowInputs<'a> {
    pub mode: ConsensusMode,
    pub pool: Pool,
    /// Where the unowed part of the pool goes: the owner UID (experiment B).
    pub burn_uid: Uid,
    /// In any order. The row does not depend on the order.
    pub claims: &'a [Claim],
}

/// Why a claim is not in the row. Its amount stays in the miner's balance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exclusion {
    /// The chain burns whatever the burn UID earns, so paying it would pay nobody.
    BurnUid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Excluded {
    pub claim: Claim,
    pub reason: Exclusion,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BuildError {
    /// The caller must submit the all-burn row instead: never nothing.
    #[error("more claims than a row can carry")]
    TooManyClaims,
    /// Two claims name one UID (other than the burn UID). The caller built its claims wrong: one
    /// UID has one hotkey on chain, so nothing here may guess which claim is right (P9).
    #[error("two claims name one UID")]
    DuplicateUid,
}

/// A row and the claims that were kept out of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Built {
    pub row: WeightRow,
    /// Sorted by UID, then amount.
    pub excluded: Vec<Excluded>,
}

/// The pool's worth in units, exactly: `floor(alpha_rao x units_per_alpha / 10^9)` in 128 bits,
/// from the `Pool`'s own two inputs.
///
/// The row never uses `Pool::value`: it saturates at `u64::MAX`, and a row built from a saturated
/// figure could pay past a claim. (A `Pool` always agrees with its inputs now: `sn46-types`
/// rebuilds it from them when it is read.)
pub fn pool_value(pool: &Pool) -> u128 {
    let product = u128::from(pool.alpha_rao()).saturating_mul(u128::from(pool.units_per_alpha()));
    let value = product.checked_div(RAO_PER_ALPHA).unwrap_or(0);
    debug_assert!(value <= product);
    debug_assert!(value < 1 << 99, "64 bits times 64 bits over 10^9");
    value
}

/// The row for these claims and this pool. Total over its input, except for the claim count.
///
/// Promises (each checked by `Built::debug_check`, the tests and the `row` fuzz target):
/// - the row is valid for its mode, so never empty;
/// - `weight x pool <= claim x row sum` for every payee: the row never pays past a claim;
/// - a larger claim never has a smaller weight; equal claims differ by at most one weight, the
///   lower UID first;
/// - the same claims in another order give the same row.
pub fn row_from_claims(inputs: &RowInputs<'_>) -> Result<Built, BuildError> {
    if inputs.claims.len() > PAYEES_MAX {
        return Err(BuildError::TooManyClaims);
    }
    let (payable, excluded) = partition(inputs)?;
    debug_assert!(payable.len().saturating_add(excluded.len()) <= inputs.claims.len());
    let shares = Shares::new(payable, pool_value(&inputs.pool));
    let row = match shares.sum() {
        Some(sum) => shares.row(sum, inputs),
        None => WeightRow::all_burn(inputs.mode, inputs.burn_uid),
    };
    let built = Built { row, excluded };
    debug_assert_eq!(built.row.largest(), WEIGHT_MAX, "one shape for both modes (P1)");
    built.debug_check(inputs);
    Ok(built)
}

/// The claims a row may pay, as (UID, amount), and those kept out of it.
type Partition = (Vec<(Uid, u64)>, Vec<Excluded>);

/// Splits the claims into those a row may pay (non-zero, sorted by UID, never the burn UID) and
/// those it may not; refused when two claims name one UID other than the burn UID.
fn partition(inputs: &RowInputs<'_>) -> Result<Partition, BuildError> {
    let mut sorted: Vec<Claim> = inputs.claims.to_vec();
    sorted.sort_unstable_by_key(|claim| (claim.uid, claim.amount));
    let mut payable = Vec::with_capacity(sorted.len());
    let mut excluded = Vec::new();
    let mut previous: Option<Uid> = None;
    let mut rest = sorted.iter().peekable();
    while let Some(claim) = rest.next() {
        let next = rest.peek().map(|other| other.uid);
        let twin = previous == Some(claim.uid) || next == Some(claim.uid);
        previous = Some(claim.uid);
        if claim.uid == inputs.burn_uid {
            excluded.push(Excluded { claim: *claim, reason: Exclusion::BurnUid });
        } else if twin {
            return Err(BuildError::DuplicateUid);
        } else if claim.amount.units().get() > 0 {
            payable.push((claim.uid, claim.amount.units().get()));
        }
    }
    debug_assert!(payable.is_sorted_by(|a, b| a.0 < b.0), "one claim per UID, sorted");
    debug_assert!(payable.iter().all(|(uid, amount)| *uid != inputs.burn_uid && *amount > 0));
    Ok((payable, excluded))
}

/// One payee while its weight is worked out.
#[derive(Debug, Clone, Copy)]
struct Seat {
    uid: Uid,
    amount: u64,
    weight: u128,
    /// `amount x sum mod denominator`: how much of the next weight the flooring took away.
    remainder: u128,
    /// The most this payee may be handed when the pool is short. Set by `hand_out`.
    cap: u128,
}

/// The payable claims of one row with the totals every step needs.
#[derive(Debug)]
struct Shares {
    /// Sorted by UID, amounts above zero.
    claims: Vec<(Uid, u64)>,
    /// Sum of the claims. Below 2^76.
    total: u128,
    /// The pool in units. Below 2^99.
    pool: u128,
    /// `max(total, pool)`: what a claim is a share of.
    denominator: u128,
}

impl Shares {
    fn new(claims: Vec<(Uid, u64)>, pool: u128) -> Self {
        debug_assert!(claims.len() <= PAYEES_MAX);
        let total =
            claims.iter().fold(0u128, |sum, (_, amount)| sum.saturating_add((*amount).into()));
        let shares = Self { claims, total, pool, denominator: total.max(pool) };
        debug_assert!(shares.total < 1 << 76, "4,096 claims of 64 bits");
        debug_assert!(shares.pool < 1 << 99, "64 bits times 64 bits over 10^9");
        shares
    }

    /// `floor(amount x sum / denominator)`. Cannot overflow: `sum` is at most
    /// `ceil(65,535 x denominator / largest claim)`, so the product is at most
    /// `65,535 x denominator + largest claim`, below 2^115.
    fn scaled(&self, amount: u64, sum: u128) -> (u128, u128) {
        debug_assert!(self.denominator > 0);
        let product = u128::from(amount).checked_mul(sum);
        debug_assert!(product.is_some(), "claim x sum fits 128 bits");
        let product = product.unwrap_or(u128::MAX);
        let weight = product.checked_div(self.denominator).unwrap_or(0);
        let remainder = product.checked_rem(self.denominator).unwrap_or(0);
        (weight, remainder)
    }

    /// The row sum, the same in both modes (P1), or `None` when the row is all burn whatever
    /// the sum.
    fn sum(&self) -> Option<u128> {
        if self.pool == 0 {
            // A pool worth nothing is no alpha or no price. Either way no claim can be reduced
            // by paying it, so nobody is paid: this is the row for inputs that cannot be trusted.
            return None;
        }
        if self.total == 0 {
            return None;
        }
        debug_assert!(self.denominator >= self.pool);
        debug_assert!(self.denominator >= self.total);
        Some(self.max_sum())
    }

    /// The sum at which the largest entry of the row is exactly 65,535.
    fn max_sum(&self) -> u128 {
        let largest = self.claims.iter().map(|(_, amount)| *amount).max().unwrap_or(0);
        debug_assert!(largest > 0, "total above zero");
        // The smallest sum at which the largest claim gets the top weight.
        let miner_sum = TOP.saturating_mul(self.denominator).div_ceil(u128::from(largest).max(1));
        debug_assert_eq!(self.scaled(largest, miner_sum).0, TOP);
        if self.total > self.pool {
            // Pool short: the burn is only what rounding leaves, fewer weights than payees.
            return miner_sum;
        }
        if self.burn_at(miner_sum) <= TOP {
            return miner_sum;
        }
        self.burn_sum(miner_sum)
    }

    /// The burn weight of a row summing to `sum` when the pool covers the claims: the sum less
    /// every miner's floor. It rises by at most one when `sum` rises by one.
    fn burn_at(&self, sum: u128) -> u128 {
        debug_assert!(self.total <= self.pool, "only without a residue to hand out");
        let miners = self
            .claims
            .iter()
            .fold(0u128, |total, (_, amount)| total.saturating_add(self.scaled(*amount, sum).0));
        debug_assert!(miners <= sum, "floors of shares that sum to at most one");
        sum.saturating_sub(miners)
    }

    /// The burn is the largest entry: a sum at which the burn weight is exactly 65,535 and one
    /// more would push it past. It exists because the burn weight starts at zero, exceeds 65,535
    /// at `miner_sum`, and never rises by more than one per step; bisection keeps one end at or
    /// below 65,535 and the other above until they are neighbours.
    fn burn_sum(&self, miner_sum: u128) -> u128 {
        debug_assert!(self.burn_at(miner_sum) > TOP);
        let spare = self.denominator.saturating_sub(self.total);
        debug_assert!(spare > 0, "a burn above 65,535 weights is more than rounding");
        // The burn weight is at least `sum x spare / denominator`, so it is past 65,535 here too.
        let burn_bound = TOP
            .saturating_mul(self.denominator)
            .checked_div(spare)
            .map_or(miner_sum, |sum| sum.saturating_add(1));
        let (mut low, mut high) = (0u128, miner_sum.min(burn_bound));
        let mut steps = 0u32;
        while high.saturating_sub(low) > 1 && steps < BISECT_STEPS_MAX {
            let middle = low.saturating_add(high.saturating_sub(low) / 2);
            if self.burn_at(middle) > TOP {
                high = middle;
            } else {
                low = middle;
            }
            steps = steps.saturating_add(1);
        }
        debug_assert_eq!(high.saturating_sub(low), 1, "the bisection finished within its bound");
        debug_assert_eq!(self.burn_at(low), TOP);
        debug_assert!(low < miner_sum, "so no miner reaches past the top weight");
        low
    }

    /// Every payee's weight in a row summing to `sum`, and the burn weight.
    fn weights(&self, sum: u128) -> (Vec<Seat>, u128) {
        let mut seats: Vec<Seat> = self
            .claims
            .iter()
            .map(|(uid, amount)| {
                let (weight, remainder) = self.scaled(*amount, sum);
                Seat { uid: *uid, amount: *amount, weight, remainder, cap: weight }
            })
            .collect();
        let floors = seats.iter().fold(0u128, |total, seat| total.saturating_add(seat.weight));
        debug_assert!(floors <= sum);
        let mut residue = sum.saturating_sub(floors);
        if self.total > self.pool {
            debug_assert!(residue < seats.len() as u128, "less than one weight lost per payee");
            residue = self.hand_out(sum, &mut seats, residue);
            seats.sort_unstable_by_key(|seat| seat.uid);
        }
        debug_assert!(seats.iter().all(|seat| seat.weight <= TOP));
        (seats, residue)
    }

    /// Pool short: nothing is meant to burn, so the weights lost to flooring go back to the
    /// payees, largest remainder first, one each per round, and never past the weight that pays
    /// the claim in full or the top weight. A second round only happens when the first could not
    /// place everything (some payees were at their cap). Returns what nobody could take, which
    /// burns. Ties go to the larger claim, then the lower UID.
    fn hand_out(&self, sum: u128, seats: &mut [Seat], residue: u128) -> u128 {
        debug_assert!(self.total > self.pool);
        debug_assert!(self.pool > 0);
        seats.sort_unstable_by(|a, b| {
            b.remainder.cmp(&a.remainder).then(b.amount.cmp(&a.amount)).then(a.uid.cmp(&b.uid))
        });
        for seat in seats.iter_mut() {
            // `amount x sum / pool`: the largest weight with `weight x pool <= amount x sum`.
            let full = u128::from(seat.amount).saturating_mul(sum).checked_div(self.pool);
            seat.cap = full.unwrap_or(0).min(TOP);
            debug_assert!(seat.weight <= seat.cap, "the floor of a smaller share");
        }
        let (mut left, mut rounds) = (residue, 0usize);
        // Each round places at least one weight or is the last, and the residue is below the
        // number of payees.
        while left > 0 && rounds < PAYEES_MAX {
            let before = left;
            for seat in seats.iter_mut().filter(|seat| seat.weight < seat.cap) {
                if left == 0 {
                    break;
                }
                seat.weight = seat.weight.saturating_add(1);
                left = left.saturating_sub(1);
            }
            if left == before {
                break;
            }
            rounds = rounds.saturating_add(1);
        }
        debug_assert!(left == 0 || seats.iter().all(|seat| seat.weight == seat.cap));
        left
    }

    fn row(&self, sum: u128, inputs: &RowInputs<'_>) -> WeightRow {
        let (seats, burn) = self.weights(sum);
        debug_assert!(burn <= TOP, "the sum was chosen so that the burn fits");
        let entries: Vec<(Uid, u16)> = seats
            .iter()
            .filter(|seat| seat.weight > 0)
            .map(|seat| (seat.uid, narrow(seat.weight)))
            .collect();
        let burn = (inputs.burn_uid, narrow(burn));
        // The weights were chosen to be a row for the mode, so this always succeeds; if a bug made
        // it fail, burning is the safe answer, never misdirecting.
        let Ok(row) = WeightRow::for_mode(inputs.mode, entries, burn) else {
            debug_assert!(false, "the chosen weights are a row for the mode");
            return WeightRow::all_burn(inputs.mode, inputs.burn_uid);
        };
        debug_assert_eq!(u128::from(row.sum()), sum, "the weights add up to the chosen sum");
        row
    }
}

/// A weight as the chain takes it. Callers have already bounded it by 65,535.
fn narrow(weight: u128) -> u16 {
    debug_assert!(weight <= TOP);
    u16::try_from(weight).unwrap_or(WEIGHT_MAX)
}

impl Built {
    /// The promises of `row_from_claims`, recomputed from the inputs by another path. Only does
    /// work in builds with debug assertions (tests and fuzzers).
    pub fn debug_check(&self, inputs: &RowInputs<'_>) {
        self.row.debug_check();
        if !cfg!(debug_assertions) {
            return;
        }
        debug_assert_eq!(self.row.mode(), inputs.mode);
        debug_assert_eq!(self.row.burn().0, inputs.burn_uid);
        let pool = pool_value(&inputs.pool);
        let sum = u128::from(self.row.sum());
        // `excluded` is sorted by UID, so membership is a binary search (a scan here made the
        // check quadratic in the number of claims).
        debug_assert!(self.excluded.is_sorted_by(|a, b| a.claim.uid <= b.claim.uid));
        let barred =
            |uid: Uid| self.excluded.binary_search_by_key(&uid, |out| out.claim.uid).is_ok();
        let mut paid: Vec<(u64, u16)> = Vec::new();
        for claim in inputs.claims.iter().filter(|claim| !barred(claim.uid)) {
            let (amount, weight) = (claim.amount.units().get(), self.row.weight_of(claim.uid));
            debug_assert!(
                u128::from(weight).saturating_mul(pool) <= u128::from(amount).saturating_mul(sum),
                "a weight never pays past its claim"
            );
            paid.push((amount, weight));
        }
        for out in &self.excluded {
            debug_assert!(
                out.claim.uid == inputs.burn_uid || self.row.weight_of(out.claim.uid) == 0
            );
        }
        debug_assert_eq!(
            paid.iter().filter(|(_, weight)| *weight > 0).count(),
            self.row.entries().len(),
            "every entry belongs to a payable claim"
        );
        paid.sort_unstable();
        debug_assert!(paid.is_sorted_by(|a, b| a.1 <= b.1), "a larger claim, no smaller weight");
    }
}
