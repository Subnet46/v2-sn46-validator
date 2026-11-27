//! The chain model on ANY submitted weights, valid row or not: the max-upscale puts the largest
//! entry at 65,535, keeps zeros at zero and non-zeros above zero, keeps the order of the weights,
//! equals `round(w x 65,535 / largest)` (halves up) in big integers, and is the identity on its
//! own output; apportioning never pays out more than the pool, leaves less than one unit per
//! entry as dust, equals `floor(pool x w / sum)` in big integers, and is `None` exactly for an
//! empty or all-zero row. And `PayRow::new` accepts any weights exactly when they are a row for the
//! mode (Yuma: largest is 65,535; Null: sum is 65,535).
#![no_main]
use libfuzzer_sys::fuzz_target;
use num_bigint::BigUint;
use sn46_payout::chain::{apportion, max_upscale, realised};
use sn46_payout::row::{PayRow, PayRowError};
use sn46_types::epoch::ConsensusMode;
use sn46_types::ids::Uid;

/// Any weights as a `PayRow`: accepted exactly when they are a row for the mode, and then the
/// row pays out the whole pool and reads back from the chain sorted and non-empty.
fn as_pay_row(pool: u64, weights: &[u16]) {
    let Some((burn, miners)) = weights.split_last() else { return };
    let entries: Vec<(Uid, u16)> =
        miners.iter().enumerate().map(|(at, w)| (Uid::new(at as u16), *w)).collect();
    let sum: u64 = weights.iter().map(|w| u64::from(*w)).sum();
    let largest = weights.iter().copied().max().unwrap_or(0);
    let paying = miners.iter().filter(|w| **w > 0).count();
    for mode in [ConsensusMode::Yuma, ConsensusMode::Null] {
        let made = PayRow::new(mode, entries.clone(), (Uid::new(u16::MAX), *burn));
        let fits = match mode {
            ConsensusMode::Yuma => largest == u16::MAX,
            ConsensusMode::Null => sum == 65_535,
        };
        let want = if paying > 4_096 {
            Some(PayRowError::TooManyEntries)
        } else if !fits && mode == ConsensusMode::Yuma {
            Some(PayRowError::NotMaxUpscaled)
        } else if !fits {
            Some(PayRowError::Sum)
        } else {
            None
        };
        assert_eq!(made.as_ref().err().copied(), want);
        let Ok(row) = made else { continue };
        assert_eq!(u64::from(row.sum()), sum);
        assert_eq!(row.entries().len(), paying);
        let stored = row.stored();
        assert!(!stored.is_empty() && stored.windows(2).all(|pair| pair[0].0 < pair[1].0));
        assert_eq!(row.to_weight_row().is_ok(), sum == 65_535);
        let paid = realised(&row, pool);
        let out: u128 = paid.miners.iter().map(|(_, share)| u128::from(*share)).sum();
        assert_eq!(out + u128::from(paid.burned) + u128::from(paid.dust), u128::from(pool));
    }
}

fuzz_target!(|input: (u64, Vec<u16>)| {
    let (pool, mut weights) = input;
    weights.truncate(4_200);
    as_pay_row(pool, &weights);
    let stored = max_upscale(&weights);
    assert_eq!(stored.len(), weights.len());
    let largest = weights.iter().copied().max().unwrap_or(0);
    if largest == 0 {
        assert_eq!(stored, weights);
        assert_eq!(apportion(pool, &weights), None);
        return;
    }
    assert_eq!(stored.iter().copied().max(), Some(u16::MAX));
    assert_eq!(max_upscale(&stored), stored, "upscaling twice changes nothing");
    for (before, after) in weights.iter().zip(&stored) {
        assert_eq!(*before == 0, *after == 0);
        let exact = (BigUint::from(*before) * 131_070u32 + largest) / (2 * u32::from(largest));
        assert_eq!(BigUint::from(*after), exact);
    }
    let mut pairs: Vec<(u16, u16)> = weights.iter().copied().zip(stored.iter().copied()).collect();
    pairs.sort_unstable();
    assert!(pairs.windows(2).all(|pair| pair[0].1 <= pair[1].1), "order kept");

    let paid = apportion(pool, &stored).expect("a row with weight in it");
    let sum: u64 = stored.iter().map(|w| u64::from(*w)).sum();
    let out: u128 = paid.iter().map(|share| u128::from(*share)).sum();
    assert!(out <= u128::from(pool));
    assert!(u128::from(pool) - out < paid.len() as u128, "dust is below one unit per entry");
    for (weight, share) in stored.iter().zip(&paid) {
        assert_eq!(BigUint::from(*share), BigUint::from(pool) * *weight / sum);
    }
});
