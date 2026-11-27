//! One miner's balance across an epoch.
//!
//! `claim = balance_before + owed` goes into the row. The chain then credits some amount, and
//! `balance_after = claim - min(credited, claim)`.
//!
//! **When the chain credits more than the claim** (its own rounding of a few rao, another
//! validator's row shifting shares, the price moving between building the row and valuing the
//! credit) the balance stops at zero and the surplus is reported as `excess`. It is not carried
//! as a negative balance and not taken from later claims: that would be a clawback, and the
//! decision is that there is none. Our own row cannot cause it (`weight x pool <= claim x sum`).
//!
//! **What is left unpaid** is split by cause, because the two parts are handled differently:
//! `short` is what the row never tried to pay because the pool could not cover the claims (or
//! the miner could not be paid at all); it is the candidate for a cash top-up. `dust` is the
//! rest: the part below one weight step, and anything the chain paid below the row's intent. It
//! waits in the balance for the next row.

use sn46_types::units::{Owed, Units};

use crate::wide::mul_div_floor;

/// The four amounts of one miner's epoch, by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CarryInputs {
    pub balance_before: Owed,
    pub owed: Owed,
    /// What the chain credited, valued in units.
    pub credited: Units,
    /// What the claim was entitled to from this pool before weights rounded it: see
    /// `entitlement`. Zero for a miner the row could not pay.
    pub entitled: Owed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Carried {
    /// `balance_before + owed`.
    pub claim: Owed,
    /// The part of the credit that paid the claim: `min(credited, claim)`.
    pub applied: Owed,
    /// The part of the credit above the claim. Ours to absorb, the miner's to keep.
    pub excess: Units,
    /// `claim - applied`. Next epoch's `balance_before` unless a top-up is paid first.
    pub balance_after: Owed,
    /// The part of `balance_after` the pool was too short for.
    pub short: Owed,
    /// The rest of `balance_after`.
    pub dust: Owed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CarryError {
    /// A balance above `u64::MAX` units ($1.8 billion). Never silently capped: a cap would
    /// forget money owed.
    #[error("balance plus owed does not fit 64 bits")]
    BalanceOverflow,
}

impl Carried {
    /// What is true of every carry, checked where it is computed and where it is used.
    pub fn debug_check(&self) {
        debug_assert_eq!(
            self.applied.checked_add(self.balance_after),
            Some(self.claim),
            "paid plus carried is the claim, to the unit"
        );
        debug_assert_eq!(
            self.short.checked_add(self.dust),
            Some(self.balance_after),
            "the two causes account for all of the balance"
        );
        debug_assert!(
            self.excess == Units::ZERO || self.balance_after == Owed::ZERO,
            "an excess only once the claim is paid in full"
        );
    }
}

/// Settles one miner's claim against what the chain credited.
pub fn carry(inputs: CarryInputs) -> Result<Carried, CarryError> {
    let CarryInputs { balance_before, owed, credited, entitled } = inputs;
    let claim = balance_before.checked_add(owed).ok_or(CarryError::BalanceOverflow)?;
    let applied = Owed::new(credited.min(claim.units()));
    let excess = credited.checked_sub(applied.units()).unwrap_or(Units::ZERO);
    let balance_after = claim.checked_sub(applied).unwrap_or(Owed::ZERO);
    // An entitlement above the claim cannot come from `entitlement`; treat it as the claim.
    let never_tried = claim.checked_sub(entitled.min(claim)).unwrap_or(Owed::ZERO);
    let short = never_tried.min(balance_after);
    let dust = balance_after.checked_sub(short).unwrap_or(Owed::ZERO);
    let carried = Carried { claim, applied, excess, balance_after, short, dust };
    debug_assert_eq!(
        applied.units().checked_add(excess),
        Some(credited),
        "every credited unit is either applied or excess"
    );
    carried.debug_check();
    Ok(carried)
}

/// The totals a pro-rata share is taken from, by name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolSplit {
    /// The sum of every payable claim of the epoch.
    pub total_claims: u128,
    /// `row::pool_value` of the epoch's pool.
    pub pool: u128,
}

/// What a payable claim is entitled to from the pool, rounded down: all of it when the pool
/// covers the claims, else its pro-rata share `claim x pool / total claims`.
pub fn entitlement(claim: Owed, split: PoolSplit) -> Owed {
    let PoolSplit { total_claims, pool } = split;
    debug_assert!(total_claims >= u128::from(claim.units().get()), "the claim is in the total");
    if total_claims <= pool {
        return claim;
    }
    // The product needs up to 140 bits, hence the wide helper. The divisor is above zero and
    // below 2^76, and the share is below the claim, so `None` cannot happen; if it did, the
    // answer that never overstates what the pool covered is zero.
    let share = mul_div_floor(claim.units().get(), pool, total_claims);
    debug_assert!(share.is_some(), "divisor in range, quotient below the claim");
    let share = share.unwrap_or(0);
    let entitled = Owed::new(Units::new(u64::try_from(share).unwrap_or(u64::MAX)));
    debug_assert!(entitled <= claim, "a share of a short pool is below the claim");
    entitled
}

/// A cash payment against a balance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TopUp {
    /// `min(cash, balance)`: never more than is outstanding.
    pub paid: Owed,
    pub balance_after: Owed,
}

/// Pays up to `cash` of a balance in cash. Whether and when to do this is policy, not arithmetic
/// (open question); whenever it is done the balance must go down by exactly what was paid, or
/// the next row pays it again.
pub fn top_up(balance: Owed, cash: Units) -> TopUp {
    let paid = Owed::new(cash.min(balance.units()));
    let balance_after = balance.checked_sub(paid).unwrap_or(Owed::ZERO);
    debug_assert!(paid <= balance);
    debug_assert_eq!(paid.checked_add(balance_after), Some(balance));
    TopUp { paid, balance_after }
}
