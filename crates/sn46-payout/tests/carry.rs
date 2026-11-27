//! One miner's balance across one epoch, the pro-rata entitlement, and the wide multiply-divide.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]

mod common;

use common::{Lcg, owed, reference};
use sn46_payout::carry::{
    Carried, CarryError, CarryInputs, PoolSplit, TopUp, carry, entitlement, top_up,
};
use sn46_payout::wide::mul_div_floor;
use sn46_types::units::Units;

fn settle(balance_before: u64, earned: u64, credited: u64, entitled: u64) -> Carried {
    carry(CarryInputs {
        balance_before: owed(balance_before),
        owed: owed(earned),
        credited: Units::new(credited),
        entitled: owed(entitled),
    })
    .unwrap()
}

#[test]
fn credited_below_the_claim_carries_the_rest() {
    let c = settle(30, 70, 64, 100);
    assert_eq!((c.claim, c.applied, c.balance_after), (owed(100), owed(64), owed(36)));
    assert_eq!((c.excess, c.short, c.dust), (Units::ZERO, owed(0), owed(36)));
}

#[test]
fn credited_exactly_the_claim_leaves_nothing() {
    let c = settle(30, 70, 100, 100);
    assert_eq!((c.applied, c.balance_after, c.excess), (owed(100), owed(0), Units::ZERO));
}

#[test]
fn credited_above_the_claim_stops_at_zero_and_reports_the_excess() {
    // The chain's own rounding, or another validator's row: the miner keeps it, no debt carried.
    let c = settle(30, 70, 107, 100);
    assert_eq!((c.applied, c.balance_after, c.excess), (owed(100), owed(0), Units::new(7)));
    // A miner owed nothing who is credited anyway.
    let c = settle(0, 0, 5, 0);
    assert_eq!(
        (c.claim, c.applied, c.balance_after, c.excess),
        (owed(0), owed(0), owed(0), Units::new(5))
    );
    // The largest credit against the largest claim.
    let c = settle(u64::MAX, 0, u64::MAX, u64::MAX);
    assert_eq!((c.balance_after, c.excess), (owed(0), Units::ZERO));
}

#[test]
fn nothing_credited_carries_everything() {
    let c = settle(30, 70, 0, 100);
    assert_eq!((c.applied, c.balance_after, c.dust), (owed(0), owed(100), owed(100)));
}

#[test]
fn a_balance_that_does_not_fit_is_an_error_not_a_cap() {
    let inputs = CarryInputs {
        balance_before: owed(u64::MAX),
        owed: owed(1),
        credited: Units::ZERO,
        entitled: owed(0),
    };
    assert_eq!(carry(inputs), Err(CarryError::BalanceOverflow));
    assert_eq!(settle(u64::MAX - 1, 1, 0, 0).balance_after, owed(u64::MAX));
}

#[test]
fn the_unpaid_part_is_split_into_pool_shortfall_and_dust() {
    // Claim 100, entitled to 60 of a short pool, credited 58: 40 short, 2 dust.
    let c = settle(0, 100, 58, 60);
    assert_eq!((c.balance_after, c.short, c.dust), (owed(42), owed(40), owed(2)));
    // The chain paid more than the entitlement (another row): the shortfall shrinks first.
    let c = settle(0, 100, 75, 60);
    assert_eq!((c.balance_after, c.short, c.dust), (owed(25), owed(25), owed(0)));
    // Not payable at all (entitled to nothing): everything unpaid is "short".
    let c = settle(40, 60, 0, 0);
    assert_eq!((c.balance_after, c.short, c.dust), (owed(100), owed(100), owed(0)));
    // An entitlement above the claim is treated as the claim.
    let c = settle(0, 100, 10, 500);
    assert_eq!((c.short, c.dust), (owed(0), owed(90)));
}

#[test]
fn a_top_up_pays_at_most_the_balance() {
    assert_eq!(top_up(owed(42), Units::new(40)), TopUp { paid: owed(40), balance_after: owed(2) });
    assert_eq!(top_up(owed(42), Units::new(50)), TopUp { paid: owed(42), balance_after: owed(0) });
    assert_eq!(top_up(owed(0), Units::new(50)), TopUp { paid: owed(0), balance_after: owed(0) });
    assert_eq!(top_up(owed(42), Units::ZERO), TopUp { paid: owed(0), balance_after: owed(42) });
}

#[test]
fn entitlement_is_the_claim_or_its_pro_rata_share() {
    let split = |total_claims, pool| PoolSplit { total_claims, pool };
    assert_eq!(entitlement(owed(100), split(400, 1_000)), owed(100), "pool covers the claims");
    assert_eq!(entitlement(owed(100), split(400, 400)), owed(100), "exactly");
    assert_eq!(entitlement(owed(100), split(400, 399)), owed(99), "one unit short, rounded down");
    assert_eq!(entitlement(owed(100), split(400, 0)), owed(0));
    assert_eq!(entitlement(owed(0), split(400, 100)), owed(0));
}

#[test]
fn entitlement_needs_more_than_128_bits() {
    // 4,096 claims of u64::MAX and a pool one unit short of them: the product has 140 bits.
    let total = 4_096 * u128::from(u64::MAX);
    let split = PoolSplit { total_claims: total, pool: total - 1 };
    assert_eq!(entitlement(owed(u64::MAX), split), owed(u64::MAX - 1));
    let split = PoolSplit { total_claims: total, pool: total / 2 };
    assert_eq!(entitlement(owed(u64::MAX), split), owed(u64::MAX / 2));
}

#[test]
fn the_wide_multiply_divide_agrees_with_big_integers() {
    assert_eq!(mul_div_floor(5, 7, 0), None, "no divisor");
    assert_eq!(mul_div_floor(5, 7, 1 << 127), None, "divisor out of range");
    assert_eq!(mul_div_floor(u64::MAX, u128::MAX, 1), None, "quotient does not fit");
    assert_eq!(mul_div_floor(0, u128::MAX, 3), Some(0));
    assert_eq!(mul_div_floor(1, u128::MAX, 1), Some(u128::MAX));
    assert_eq!(mul_div_floor(u64::MAX, u128::MAX, (1 << 127) - 1), Some(2 * u128::from(u64::MAX)));
    let mut random = Lcg(11);
    for _ in 0..20_000 {
        let a = random.amount();
        let b = (u128::from(random.amount()) << (random.below(65))) | u128::from(random.next());
        let d = ((u128::from(random.amount()) << (random.below(64))) | 1) >> random.below(3);
        if d == 0 || d >> 127 != 0 {
            continue;
        }
        assert_eq!(mul_div_floor(a, b, d), reference::mul_div_floor(a, b, d), "{a} x {b} / {d}");
    }
}
