//! The row: one named test per corner case in `corner-cases-payout.md`. Every row built here is
//! also checked against the big-integer reference (see `common::build`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]

mod common;

use common::{Lcg, MODES, TOP, build, claims, owed, pool_of, uid, weights};
use sn46_payout::PAYEES_MAX;
use sn46_payout::chain::{Submitted, apportion, max_upscale, realised, realised_raw, value};
use sn46_payout::row::{
    BuildError, Exclusion, PayRow, PayRowError, RowInputs, pool_value, row_from_claims,
};
use sn46_types::epoch::ConsensusMode::{Null, Yuma};
use sn46_types::epoch::{Pool, PoolInputs, RowError};
use sn46_types::units::Units;

// ------------------------------------------------------------------ how many payees

#[test]
fn no_payees_is_the_all_burn_row() {
    for mode in MODES {
        let built = build(mode, pool_of(1_000_000), 0, &[]);
        assert_eq!(built.row, PayRow::all_burn(mode, uid(0)));
        assert_eq!(built.row.sum(), 65_535);
    }
}

#[test]
fn claims_of_zero_are_the_all_burn_row() {
    for mode in MODES {
        let built = build(mode, pool_of(1_000_000), 0, &[(1, 0), (2, 0), (3, 0)]);
        assert_eq!(built.row, PayRow::all_burn(mode, uid(0)));
        assert!(built.excluded.is_empty());
    }
}

#[test]
fn one_payee_owed_a_tenth_of_the_pool() {
    // Null: 10/100 of 65,535, rounded down; the burn takes the rest.
    let null = build(Null, pool_of(100), 0, &[(7, 10)]);
    assert_eq!((weights(&null, &[7]), null.row.burn().1), (vec![6_553], 58_982));
    // Yuma: the burn is the largest entry, so it is 65,535 and the miner is 1/9 of it.
    let yuma = build(Yuma, pool_of(100), 0, &[(7, 10)]);
    assert_eq!((weights(&yuma, &[7]), yuma.row.burn().1), (vec![7_281], TOP));
    assert_eq!(realised(&yuma.row, 100).paid_to(uid(7)), 9, "one weight step short of 10");
}

#[test]
fn one_payee_owed_more_than_the_pool_takes_all_of_it() {
    for mode in MODES {
        let built = build(mode, pool_of(100), 0, &[(7, 250)]);
        assert_eq!((weights(&built, &[7]), built.row.burn().1), (vec![TOP], 0));
        assert_eq!(realised(&built.row, 100).paid_to(uid(7)), 100);
    }
}

fn equal_claims(count: u16, each: u64) -> Vec<(u16, u64)> {
    (1..=count).map(|u| (u, each)).collect()
}

#[test]
fn payees_255_256_and_4096_with_equal_claims_and_a_short_pool() {
    for count in [255u16, 256, 4_096] {
        let list = equal_claims(count, 1_000_000);
        // Yuma: every miner is the largest entry.
        let yuma = build(Yuma, pool_of(77_777), 0, &list);
        assert!(yuma.row.entries().iter().all(|(_, w)| *w == TOP));
        assert_eq!(yuma.row.burn().1, 0);
        // Null: 65,535 does not divide evenly; the residue goes to the lowest UIDs, one each.
        let null = build(Null, pool_of(77_777), 0, &list);
        let (floor, extra) = (65_535 / count, 65_535 % count);
        for (u, w) in null.row.entries() {
            assert_eq!(*w, if u.get() <= extra { floor + 1 } else { floor }, "uid {u:?}");
        }
        assert_eq!(null.row.burn().1, 0, "a short pool burns nothing");
    }
}

#[test]
fn payees_4096_with_equal_claims_and_a_rich_pool() {
    let list = equal_claims(4_096, 1_000_000);
    let pool = pool_of(4_096 * 1_000_000 * 4);
    // Null: each is owed 1/16384 of the pool: 3 weights of 65,535, paying 3/4 of the claim...
    let null = build(Null, pool, 0, &list);
    assert!(null.row.entries().iter().all(|(_, w)| *w == 3));
    assert_eq!(realised(&null.row, pool.alpha_rao()).paid_to(uid(1)), 750_011);
    // ...Yuma: the burn (3/4 of the pool) is 65,535 and each miner 5 of it: 15/16 of the claim.
    let yuma = build(Yuma, pool, 0, &list);
    assert_eq!(yuma.row.burn().1, TOP);
    assert!(yuma.row.entries().iter().all(|(_, w)| *w == 5));
    assert_eq!(realised(&yuma.row, pool.alpha_rao()).paid_to(uid(1)), 952_392);
}

#[test]
fn more_than_4096_claims_is_refused_not_truncated() {
    let list = claims(&equal_claims(4_097, 5));
    assert_eq!(list.len(), PAYEES_MAX + 1);
    for mode in MODES {
        let inputs = RowInputs { mode, pool: pool_of(100), burn_uid: uid(0), claims: &list };
        assert_eq!(row_from_claims(&inputs), Err(BuildError::TooManyClaims));
    }
}

// ------------------------------------------------------------------ sizes of claims and pools

#[test]
fn three_equal_claims_split_a_short_pool_exactly() {
    for mode in MODES {
        let built = build(mode, pool_of(100), 0, &[(1, 50), (2, 50), (3, 50)]);
        let each = if mode == Yuma { TOP } else { 21_845 };
        assert_eq!(weights(&built, &[1, 2, 3]), vec![each; 3]);
        assert_eq!(built.row.burn().1, 0);
        assert_eq!(realised(&built.row, 100).paid_to(uid(2)), 33);
    }
}

#[test]
fn one_claim_dwarfs_the_rest() {
    // The whale takes the row; the others are below one weight step and wait.
    let list = [(1, u64::MAX), (2, 1), (3, 1)];
    let null = build(Null, pool_of(1_000_000_000_000), 0, &list);
    assert_eq!((weights(&null, &[1, 2, 3]), null.row.burn().1), (vec![TOP, 0, 0], 0));
    // Yuma: the row sums to 65,536. The whale cannot go past the top weight and the others may
    // not be given a weight worth more than their claim, so one weight burns.
    let yuma = build(Yuma, pool_of(1_000_000_000_000), 0, &list);
    assert_eq!((weights(&yuma, &[1, 2, 3]), yuma.row.burn().1), (vec![TOP, 0, 0], 1));
    // Two whales at the very top of the range do not overflow anything.
    for mode in MODES {
        let built = build(mode, pool_of(u64::MAX), 0, &[(1, u64::MAX), (2, u64::MAX - 1), (3, 7)]);
        assert!(weights(&built, &[1])[0] >= weights(&built, &[2])[0]);
    }
}

#[test]
fn claims_of_one_unit_against_a_huge_pool_all_burn() {
    for mode in MODES {
        let built = build(mode, pool_of(u64::MAX), 0, &equal_claims(300, 1));
        assert_eq!(built.row, PayRow::all_burn(mode, uid(0)), "every weight rounds to zero");
    }
}

#[test]
fn huge_claims_against_a_pool_of_one_unit() {
    // A valid row that pays nobody anything: one unit cannot be split.
    for mode in MODES {
        let built = build(mode, pool_of(1), 0, &[(1, u64::MAX), (2, u64::MAX), (3, u64::MAX)]);
        let each = if mode == Yuma { TOP } else { 21_845 };
        assert_eq!(weights(&built, &[1, 2, 3]), vec![each; 3]);
        let paid = realised(&built.row, 1);
        assert_eq!((paid.paid_to(uid(1)), paid.burned, paid.dust), (0, 0, 1));
    }
    // With one claimant the unit is paid.
    let built = build(Null, pool_of(1), 0, &[(1, u64::MAX)]);
    assert_eq!(realised(&built.row, 1).paid_to(uid(1)), 1);
}

#[test]
fn a_pool_worth_nothing_is_all_burn_even_with_claims() {
    let no_alpha = Pool::new(PoolInputs { alpha_rao: 0, units_per_alpha: 4_544_000_000 });
    let no_price = Pool::new(PoolInputs { alpha_rao: 147_600_000_000, units_per_alpha: 0 });
    // Alpha so cheap that the whole pool is worth less than one unit.
    let under_a_unit = Pool::new(PoolInputs { alpha_rao: 999_999_999, units_per_alpha: 1 });
    for pool in [no_alpha, no_price, under_a_unit] {
        for mode in MODES {
            let built = build(mode, pool, 0, &[(1, 500), (2, 900)]);
            assert_eq!(built.row, PayRow::all_burn(mode, uid(0)));
        }
    }
}

#[test]
fn total_claims_one_under_equal_to_and_one_over_the_pool() {
    // Null. Equal: no burn share, but the two lost fractions burn (2 weights of 65,535).
    let equal = build(Null, pool_of(1_000), 0, &[(1, 333), (2, 333), (3, 334)]);
    assert_eq!(
        (weights(&equal, &[1, 2, 3]), equal.row.burn().1),
        (vec![21_823, 21_823, 21_888], 1)
    );
    // One under: one unit of 1,000 is the burn's share.
    let under = build(Null, pool_of(1_000), 0, &[(1, 333), (2, 333), (3, 333)]);
    assert_eq!((weights(&under, &[1, 2, 3]), under.row.burn().1), (vec![21_823; 3], 66));
    // One over: the pool is short, so the lost fractions are handed back, never past a claim.
    let over = build(Null, pool_of(1_000), 0, &[(1, 334), (2, 334), (3, 333)]);
    assert_eq!((weights(&over, &[1, 2, 3]), over.row.burn().1), (vec![21_867, 21_867, 21_801], 0));
    // Yuma, same three. The largest claim is 65,535 in each.
    let equal = build(Yuma, pool_of(1_000), 0, &[(1, 333), (2, 333), (3, 334)]);
    assert_eq!((weights(&equal, &[1, 2, 3]), equal.row.burn().1), (vec![65_338, 65_338, TOP], 2));
    let under = build(Yuma, pool_of(1_000), 0, &[(1, 333), (2, 333), (3, 333)]);
    assert_eq!((weights(&under, &[1, 2, 3]), under.row.burn().1), (vec![TOP; 3], 197));
    let over = build(Yuma, pool_of(1_000), 0, &[(1, 334), (2, 334), (3, 333)]);
    assert_eq!((weights(&over, &[1, 2, 3]), over.row.burn().1), (vec![TOP, TOP, 65_339], 0));
}

#[test]
fn every_weight_rounding_to_zero_is_all_burn_never_empty() {
    // Null: a claim gets a weight only from pool / 65,535 upward.
    let pool = pool_of(65_535 * 1_000);
    let null = build(Null, pool, 0, &[(1, 999), (2, 999), (3, 1)]);
    assert_eq!(null.row, PayRow::all_burn(Null, uid(0)));
    let null = build(Null, pool, 0, &[(1, 999), (2, 1_000), (3, 1)]);
    assert_eq!(null.row.entries(), &[(uid(2), 1)]);
    // Yuma: the step is one 65,535th of the burn, which is a little less than the pool.
    let yuma = build(Yuma, pool, 0, &[(1, 999), (2, 999), (3, 1)]);
    assert_eq!(yuma.row, PayRow::all_burn(Yuma, uid(0)));
    let yuma = build(Yuma, pool, 0, &[(1, 999), (2, 1_000), (3, 1)]);
    assert_eq!(yuma.row.entries(), &[(uid(2), 1)]);
    assert_eq!(yuma.row.burn().1, TOP);
}

// ------------------------------------------------------------------ who may be paid

#[test]
fn a_claim_for_the_burn_uid_is_kept_out_of_the_row() {
    for mode in MODES {
        let built = build(mode, pool_of(1_000), 5, &[(5, 400), (6, 100)]);
        assert_eq!(built.row.burn().0, uid(5));
        assert_eq!(built.row.entries().len(), 1);
        assert_eq!(built.excluded.len(), 1);
        assert_eq!(built.excluded[0].reason, Exclusion::BurnUid);
        assert_eq!(built.excluded[0].claim.amount, owed(400));
        // The excluded 400 is not in the total: uid 6 is owed 100 of 1,000, not 100 of a short
        // pool.
        assert_eq!(realised(&built.row, 1_000).paid_to(uid(6)), 99);
    }
}

#[test]
fn a_uid_claimed_twice_is_paid_for_neither_claim() {
    for mode in MODES {
        let built = build(mode, pool_of(1_000), 0, &[(3, 100), (4, 200), (3, 50), (3, 0)]);
        assert_eq!(built.row.entries().len(), 1);
        assert_eq!(built.row.weight_of(uid(3)), 0);
        let reasons: Vec<_> = built.excluded.iter().map(|out| (out.claim, out.reason)).collect();
        let c = claims(&[(3, 0), (3, 50), (3, 100)]);
        assert_eq!(
            reasons,
            c.into_iter().map(|c| (c, Exclusion::DuplicateUid)).collect::<Vec<_>>()
        );
    }
    // Twice the burn UID: it is the burn rule that applies.
    let built = build(Null, pool_of(1_000), 3, &[(3, 100), (3, 100)]);
    assert!(built.excluded.iter().all(|out| out.reason == Exclusion::BurnUid));
}

// ------------------------------------------------------------------ Yuma: who is the largest

#[test]
fn yuma_when_a_miner_is_the_largest_entry() {
    // Miner 1 is owed 60% of the pool; the burn's share is 10%.
    let built = build(Yuma, pool_of(1_000_000), 0, &[(1, 600_000), (2, 300_000)]);
    assert_eq!((weights(&built, &[1, 2]), built.row.burn().1), (vec![TOP, 32_767], 10_923));
    assert_eq!(built.row.largest(), TOP);
    let paid = realised(&built.row, 1_000_000);
    assert_eq!((paid.paid_to(uid(1)), paid.paid_to(uid(2))), (600_000, 299_995));
}

#[test]
fn yuma_when_the_burn_is_the_largest_entry() {
    let built = build(Yuma, pool_of(1_000_000), 0, &[(1, 300_000), (2, 100_000)]);
    assert_eq!((weights(&built, &[1, 2]), built.row.burn().1), (vec![32_767, 10_922], TOP));
    let paid = realised(&built.row, 1_000_000);
    assert_eq!((paid.paid_to(uid(1)), paid.paid_to(uid(2))), (299_998, 99_996));
}

#[test]
fn yuma_when_miner_and_burn_tie_for_largest() {
    // Miner and burn are each owed exactly half.
    let built = build(Yuma, pool_of(1_000_000), 0, &[(1, 500_000)]);
    assert_eq!((weights(&built, &[1]), built.row.burn().1), (vec![TOP], TOP));
    assert_eq!(realised(&built.row, 1_000_000).paid_to(uid(1)), 500_000);
    // A hair under half: the burn is the largest and the miner loses one step.
    let built = build(Yuma, pool_of(1_000_000), 0, &[(1, 499_999)]);
    assert_eq!((weights(&built, &[1]), built.row.burn().1), (vec![65_534], TOP));
    // A hair over: the miner is.
    let built = build(Yuma, pool_of(1_000_000), 0, &[(1, 500_001)]);
    assert_eq!((weights(&built, &[1]), built.row.burn().1), (vec![TOP], 65_535));
}

#[test]
fn yuma_burn_within_rounding_of_the_largest_miner() {
    // 300 payees and a burn share just below the largest claim: at the sum where the miner is
    // 65,535 the burn would be pushed above it by the other payees' lost fractions, so the row
    // has to fall back to the burn being the largest.
    let mut list: Vec<(u16, u64)> = (2..=300).map(|u| (u, 7 + u64::from(u) % 13)).collect();
    list.push((1, 1_000_000));
    let others: u64 = list.iter().filter(|(u, _)| *u != 1).map(|(_, c)| *c).sum();
    let built = build(Yuma, pool_of(1_000_000 + others + 999_999), 0, &list);
    assert_eq!(built.row.burn().1, TOP);
    assert_eq!(built.row.largest(), TOP);
    assert!(built.row.weight_of(uid(1)) < TOP);
}

#[test]
fn the_chain_rescale_as_observed_in_experiment_b() {
    // Stored rows read back from the local chain.
    assert_eq!(max_upscale(&[10, 54, 27, 9]), vec![12_136, 65_535, 32_768, 10_923]);
    assert_eq!(max_upscale(&[1, 2, 7]), vec![9_362, 18_724, 65_535]);
    assert_eq!(max_upscale(&[0, 0]), vec![0, 0]);
    assert_eq!(max_upscale(&[]), Vec::<u16>::new());
    // And what that row was credited: within 7 rao of pool x W / sum(W).
    let entries = [(uid(3), 54), (uid(4), 27), (uid(5), 9)];
    let row = Submitted { mode: Yuma, entries: &entries, burn: (uid(0), 10) };
    let paid = realised_raw(&row, 16_400_091_520).unwrap();
    let observed = [(3, 8_855_984_562u64), (4, 4_428_059_846), (5, 1_476_064_989)];
    for (u, credited) in observed {
        assert!(paid.paid_to(uid(u)).abs_diff(credited) <= 7, "uid {u}");
    }
    assert!(paid.burned.abs_diff(1_639_982_118) <= 7);
}

#[test]
fn a_row_summing_to_65535_submitted_under_yuma_pays_past_a_claim() {
    // Why Yuma rows are built max-upscaled. The pool is 65,535 x 1,000, so one Null weight pays
    // exactly 1,000 and this Null row is exact: 43,690 / 1 / 21,844.
    let pool = pool_of(65_535_000);
    let null = build(Null, pool, 0, &[(1, 43_690_000), (2, 1_000)]);
    assert_eq!((weights(&null, &[1, 2]), null.row.burn().1), (vec![43_690, 1], 21_844));
    assert_eq!(realised(&null.row, 65_535_000).paid_to(uid(2)), 1_000);
    // Under Yuma the chain rescales by 1.5 and rounds 1.5 up to 2: a third too much.
    let as_yuma = Submitted { mode: Yuma, entries: null.row.entries(), burn: null.row.burn() };
    assert_eq!(realised_raw(&as_yuma, 65_535_000).unwrap().paid_to(uid(2)), 1_333);
    // The Yuma row for the same claims holds the line. Its weight step is 666 units and the
    // claim is one and a half steps, so one step is paid and 334 wait in the balance.
    let yuma = build(Yuma, pool, 0, &[(1, 43_690_000), (2, 1_000)]);
    assert_eq!((weights(&yuma, &[1, 2]), yuma.row.burn().1), (vec![TOP, 1], 32_767));
    assert_eq!(realised(&yuma.row, 65_535_000).paid_to(uid(2)), 666);
}

#[test]
fn a_burn_entry_the_chain_drops_hands_the_whole_pool_to_the_miners() {
    // Not something the row can prevent: the chain drops a validator's weight on itself (unless
    // it is the owner hotkey leading under Null). If the burn UID were the submitter's own UID
    // the burn entry would vanish and the miners would share everything. Here: owed 400 of 1,000.
    for mode in MODES {
        let built = build(mode, pool_of(1_000), 0, &[(1, 300), (2, 100)]);
        let kept = realised(&built.row, 1_000);
        assert!(kept.paid_to(uid(1)) <= 300 && kept.paid_to(uid(2)) <= 100);
        let masked = Submitted { mode, entries: built.row.entries(), burn: (uid(0), 0) };
        let paid = realised_raw(&masked, 1_000).unwrap();
        assert_eq!((paid.paid_to(uid(1)), paid.paid_to(uid(2))), (750, 249), "{mode:?}");
    }
}

#[test]
fn rows_with_nothing_in_them_are_not_paid_by_weight() {
    assert_eq!(apportion(1_000, &[]), None);
    assert_eq!(apportion(1_000, &[0, 0, 0]), None);
    for mode in MODES {
        let empty = Submitted { mode, entries: &[], burn: (uid(0), 0) };
        assert_eq!(realised_raw(&empty, 1_000), None);
    }
    assert_eq!(apportion(0, &[1, 2]), Some(vec![0, 0]));
    assert_eq!(apportion(u64::MAX, &[TOP]), Some(vec![u64::MAX]));
}

// ------------------------------------------------------------------ fairness and determinism

#[test]
fn ties_go_to_the_lower_uid_and_differ_by_one_weight() {
    // Four claims of 1 against a pool of 3: 65,535 / 4 leaves 3 weights over.
    let built = build(Null, pool_of(3), 0, &[(9, 1), (4, 1), (6, 1), (2, 1)]);
    assert_eq!(weights(&built, &[2, 4, 6, 9]), vec![16_384, 16_384, 16_384, 16_383]);
    assert_eq!(built.row.burn().1, 0);
}

#[test]
fn the_residue_never_lifts_a_weight_past_its_claim() {
    // Pool 1,000, claims 999 + 2: the exact shares are 65,404.06 and 130.93 weights. The one lost
    // weight goes to the larger remainder, and 131 weights still pay less than the claim of 2.
    let built = build(Null, pool_of(1_000), 0, &[(1, 999), (2, 2)]);
    assert_eq!((weights(&built, &[1, 2]), built.row.burn().1), (vec![65_404, 131], 0));
    let paid = realised(&built.row, 1_000);
    assert_eq!((paid.paid_to(uid(1)), paid.paid_to(uid(2))), (998, 1));
    // Pool 65,535, claims 65,535 and 1: shares are 65,534.0000 and 0.99998 weights; the one lost
    // weight cannot go to the big claim (already at the top) nor past the small claim.
    let built = build(Null, pool_of(65_535), 0, &[(1, 65_535), (2, 1)]);
    assert_eq!((weights(&built, &[1, 2]), built.row.burn().1), (vec![65_534, 1], 0));
}

#[test]
fn the_same_claims_in_any_order_give_the_same_row() {
    let mut random = Lcg(7);
    for round in 0..200 {
        let count = random.below(40) as usize;
        let mut list: Vec<(u16, u64)> =
            (0..count).map(|_| (random.below(30) as u16, random.amount())).collect();
        let pool = pool_of(random.amount());
        let mode = MODES[round % 2];
        let first = build(mode, pool, 0, &list);
        for _ in 0..3 {
            for i in (1..list.len()).rev() {
                list.swap(i, random.below(i as u64 + 1) as usize);
            }
            assert_eq!(build(mode, pool, 0, &list), first);
        }
    }
}

#[test]
fn random_rows_agree_with_the_reference() {
    // `build` does the checking. Prices other than one unit per rao are covered here.
    let mut random = Lcg(46);
    for round in 0..3_000 {
        let count = random.below(if round % 50 == 0 { 600 } else { 24 }) as usize;
        let list: Vec<(u16, u64)> =
            (0..count).map(|_| (random.below(700) as u16, random.amount())).collect();
        let pool = Pool::new(PoolInputs {
            alpha_rao: random.amount(),
            units_per_alpha: [1_000_000_000, 4_544_000_000, random.amount()][round % 3],
        });
        build(MODES[round % 2], pool, random.below(4) as u16, &list);
    }
}

#[test]
fn every_small_case_agrees_with_the_reference() {
    // Exhaustive: up to three claims of 0..=7 units, every pool of 0..=24 units, both modes.
    for a in 0..=7u64 {
        for b in 0..=a {
            for c in 0..=b {
                for pool in 0..=24u64 {
                    for mode in MODES {
                        build(mode, pool_of(pool), 0, &[(1, a), (2, b), (3, c)]);
                    }
                }
            }
        }
    }
}

#[test]
fn pool_one_unit_around_the_total_for_random_claims() {
    let mut random = Lcg(3);
    for round in 0..600 {
        let count = 1 + random.below(12) as usize;
        let list: Vec<(u16, u64)> =
            (0..count).map(|i| (i as u16 + 1, 1 + random.below(1 << (round % 40)))).collect();
        let total: u64 = list.iter().map(|(_, c)| *c).sum();
        for pool in [total - 1, total, total + 1] {
            for mode in MODES {
                let built = build(mode, pool_of(pool), 0, &list);
                let paid = realised(&built.row, pool);
                let out: u64 = paid.miners.iter().map(|(_, p)| *p).sum();
                assert_eq!(out + paid.burned + paid.dust, pool);
            }
        }
    }
}

#[test]
fn the_highest_uid_is_an_ordinary_uid() {
    for mode in MODES {
        let built =
            build(mode, pool_of(1_000), u16::MAX, &[(u16::MAX, 5), (u16::MAX - 1, 500), (0, 500)]);
        assert_eq!(built.row.burn().0, uid(u16::MAX));
        assert_eq!(built.row.entries().len(), 2);
        assert_eq!(built.excluded.len(), 1);
        assert_eq!(built.row.weight_of(uid(0)), built.row.weight_of(uid(u16::MAX - 1)));
    }
}

#[test]
fn null_rows_are_coarser_than_yuma_rows_when_many_miners_share_the_pool() {
    // 256 miners owed about 1,000,000 each against a pool of half the total. A Null row has
    // 65,535 weights for everybody (about 256 each, so pay moves in steps of 0.4% of a share); a
    // Yuma row has 65,535 for the largest claim alone. The gap is what waits in balances.
    let list: Vec<(u16, u64)> = (1..=256).map(|u| (u, 1_000_000 + u64::from(u) * 1_009)).collect();
    let total: u64 = list.iter().map(|(_, c)| *c).sum();
    let pool = total / 2;
    let worst_gap = |mode| {
        let built = build(mode, pool_of(pool), 0, &list);
        let paid = realised(&built.row, pool);
        let gap = |(u, claim): &(u16, u64)| (claim / 2).saturating_sub(paid.paid_to(uid(*u)));
        (list.iter().map(gap).max().unwrap(), paid.burned + paid.dust)
    };
    let (null_gap, null_unpaid) = worst_gap(Null);
    let (yuma_gap, yuma_unpaid) = worst_gap(Yuma);
    assert_eq!((null_gap, null_unpaid), (1_106, 133));
    assert_eq!((yuma_gap, yuma_unpaid), (5, 128));
}

// ------------------------------------------------------------------ the pool's own rounding

#[test]
fn a_saturated_pool_value_is_not_used_for_the_row() {
    // 2 alpha at u64::MAX units each is worth 2 x u64::MAX; `Pool::value` says u64::MAX.
    let pool = Pool::new(PoolInputs { alpha_rao: 2_000_000_000, units_per_alpha: u64::MAX });
    assert_eq!(pool.value(), Units::new(u64::MAX));
    assert_eq!(pool_value(&pool), 2 * u128::from(u64::MAX));
    // A miner owed u64::MAX is owed half of this pool, not all of it.
    let built = build(Null, pool, 0, &[(1, u64::MAX)]);
    assert_eq!((weights(&built, &[1]), built.row.burn().1), (vec![32_767], 32_768));
    let rao = realised(&built.row, pool.alpha_rao()).paid_to(uid(1));
    assert_eq!(rao, 999_984_740);
    assert_eq!(value(rao, pool.units_per_alpha()).get(), 18_446_462_576_394_986_807);
    // The largest pool the type can express, against the largest claims.
    let huge = Pool::new(PoolInputs { alpha_rao: u64::MAX, units_per_alpha: u64::MAX });
    for mode in MODES {
        build(mode, huge, 0, &equal_claims(4_096, u64::MAX));
        build(mode, huge, 0, &[(1, u64::MAX), (2, 1)]);
    }
}

#[test]
fn paid_alpha_valued_at_the_pool_price_never_exceeds_the_claim() {
    // 147.6 alpha at $0.4544: the pool of experiment B's worked example, $67.06944.
    let pool = Pool::new(PoolInputs { alpha_rao: 147_600_000_000, units_per_alpha: 4_544_000_000 });
    let list = [(1, 300_000_000_000u64), (2, 123_456_789), (3, 10_233_999), (4, 10_234_000)];
    for mode in MODES {
        let built = build(mode, pool, 0, &list);
        let paid = realised(&built.row, pool.alpha_rao());
        for (u, claim) in list {
            let credited = value(paid.paid_to(uid(u)), pool.units_per_alpha()).get();
            assert!(credited <= claim);
            // One weight step is about $0.001 of this pool under Null (experiment C, finding 1).
            if mode == Null {
                assert!(claim - credited <= 10_234_000 + 1, "uid {u} lost {}", claim - credited);
            }
        }
    }
}

// ------------------------------------------------------------------ the row type

#[test]
fn pay_row_refuses_what_is_not_a_row_for_its_mode() {
    let u = uid;
    assert_eq!(PayRow::new(Null, vec![], (u(0), 0)), Err(PayRowError::Sum));
    assert_eq!(PayRow::new(Yuma, vec![], (u(0), 0)), Err(PayRowError::NotMaxUpscaled));
    assert_eq!(PayRow::new(Null, vec![(u(1), 10)], (u(0), 10)), Err(PayRowError::Sum));
    assert_eq!(
        PayRow::new(Yuma, vec![(u(1), 10)], (u(0), 65_525)),
        Err(PayRowError::NotMaxUpscaled)
    );
    assert_eq!(PayRow::new(Null, vec![(u(1), TOP)], (u(0), TOP)), Err(PayRowError::Sum));
    let twice = vec![(u(1), 5), (u(1), 5)];
    assert_eq!(PayRow::new(Null, twice, (u(0), 65_525)), Err(PayRowError::Duplicate));
    assert_eq!(PayRow::new(Yuma, vec![(u(0), 5)], (u(0), TOP)), Err(PayRowError::BurnIsPayee));
    let many: Vec<_> = (1..=4_097).map(|n| (u(n), 1)).collect();
    assert_eq!(PayRow::new(Yuma, many, (u(0), TOP)), Err(PayRowError::TooManyEntries));
    let row = PayRow::new(Yuma, vec![(u(9), TOP), (u(3), 0), (u(2), 35)], (u(0), 400)).unwrap();
    assert_eq!(row.entries(), &[(u(2), 35), (u(9), TOP)], "sorted, zero weights dropped");
    assert_eq!((row.sum(), row.largest()), (65_970, TOP));
    assert_eq!((row.weight_of(u(2)), row.weight_of(u(3)), row.weight_of(u(0))), (35, 0, 400));
}

#[test]
fn only_some_rows_fit_the_shared_weight_row_type() {
    // Every Null row does.
    let null = build(Null, pool_of(1_000_000), 0, &[(1, 600_000), (2, 300_000)]);
    let shared = null.row.to_weight_row().unwrap();
    assert_eq!((shared.entries(), shared.burn()), (null.row.entries(), null.row.burn()));
    // A Yuma row with one non-zero entry does.
    assert!(PayRow::all_burn(Yuma, uid(0)).to_weight_row().is_ok());
    assert!(build(Yuma, pool_of(10), 0, &[(1, 50)]).row.to_weight_row().is_ok());
    // Any other Yuma row does not: `WeightRow` insists on a sum of 65,535 (see the findings).
    let yuma = build(Yuma, pool_of(1_000_000), 0, &[(1, 600_000), (2, 300_000)]);
    assert_eq!(yuma.row.to_weight_row(), Err(RowError::Sum));
}

#[test]
fn leftover_weights_go_round_again_when_small_claims_may_not_take_them() {
    // One claim of 1,000,000 and five of 7 against a pool of 600,000. Each small claim's share is
    // 0.46 of a weight, and one whole weight would pay it 9, past its claim. So three weights are
    // lost to rounding and only the big claim may take them.
    let list = [(1, 1_000_000), (2, 7), (3, 7), (4, 7), (5, 7), (6, 7)];
    // Null: it takes one per round for three rounds, 65,532 -> 65,535.
    let null = build(Null, pool_of(600_000), 0, &list);
    assert_eq!((null.row.entries(), null.row.burn().1), (&[(uid(1), TOP)][..], 0));
    assert_eq!(realised(&null.row, 600_000).paid_to(uid(1)), 600_000);
    // Yuma: the big claim is already at the top weight of a row summing to 65,538, so the three
    // weights burn: 27 units of the pool, although the pool is short.
    let yuma = build(Yuma, pool_of(600_000), 0, &list);
    assert_eq!((yuma.row.entries(), yuma.row.burn().1), (&[(uid(1), TOP)][..], 3));
    assert_eq!(realised(&yuma.row, 600_000).paid_to(uid(1)), 599_972);
}

#[test]
fn the_yuma_sum_pays_as_much_as_any_other_sum_with_the_burn_at_the_top() {
    // When the burn is the largest entry several row sums put it at exactly 65,535. Brute force
    // over every sum: none of them pays the miners more in total than the one the bisection picks.
    let mut random = Lcg(5);
    let mut cases = 0;
    for _ in 0..150 {
        let count = 1 + random.below(5) as usize;
        let list: Vec<(u16, u64)> =
            (0..count).map(|i| (i as u16 + 1, 1 + random.below(3_000))).collect();
        let total: u64 = list.iter().map(|(_, c)| *c).sum();
        let pool = total * (3 + random.below(40)) + random.below(1_000);
        let built = build(Yuma, pool_of(pool), 0, &list);
        if built.row.burn().1 != TOP || built.row.entries().iter().any(|(_, w)| *w == TOP) {
            continue;
        }
        let ours: u64 = realised(&built.row, pool).miners.iter().map(|(_, p)| *p).sum();
        let mut best = 0u64;
        for sum in 65_535u64..150_000 {
            let weights: Vec<u64> = list.iter().map(|(_, c)| c * sum / pool).collect();
            if sum - weights.iter().sum::<u64>() == 65_535 {
                best = best.max(weights.iter().map(|w| pool * w / sum).sum());
            }
        }
        assert_eq!(ours, best, "pool {pool} claims {list:?}");
        cases += 1;
    }
    assert!(cases > 100);
}
