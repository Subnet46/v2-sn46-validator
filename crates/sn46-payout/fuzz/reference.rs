//! An independent reference for the row, over arbitrary-precision integers and plain tuples.
//!
//! It shares no code and no types with `sn46-payout` and is written the slow, obvious way: exact
//! fractions, a map instead of a sort to find duplicates, and largest remainder in explicit rounds
//! ("everybody who may still take one more gets one, whoever lost the most first, until nothing is
//! left or nobody may take more").
//! Included by the unit tests and by the fuzz targets with `#[path]`.
#![allow(dead_code, clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]
#![allow(clippy::cast_possible_truncation)]

use std::collections::BTreeMap;

use num_bigint::BigUint;
use num_integer::Integer;
use num_traits::{One, ToPrimitive, Zero};

pub const TOP: u32 = 65_535;

#[derive(Debug, Clone)]
pub struct Case {
    pub yuma: bool,
    pub alpha_rao: u64,
    pub units_per_alpha: u64,
    pub burn_uid: u16,
    pub claims: Vec<(u16, u64)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// Sorted by UID, weights above zero.
    pub entries: Vec<(u16, u16)>,
    pub burn: u16,
}

fn big(n: u64) -> BigUint {
    BigUint::from(n)
}

pub fn pool_units(case: &Case) -> BigUint {
    big(case.alpha_rao) * big(case.units_per_alpha) / big(1_000_000_000)
}

/// Claims a row may pay: the UID is named once, is not the burn UID, and the amount is not zero.
pub fn payable(case: &Case) -> BTreeMap<u16, u64> {
    let mut times: BTreeMap<u16, u32> = BTreeMap::new();
    for (uid, _) in &case.claims {
        *times.entry(*uid).or_default() += 1;
    }
    case.claims
        .iter()
        .filter(|(uid, amount)| times[uid] == 1 && *uid != case.burn_uid && *amount > 0)
        .copied()
        .collect()
}

/// The weights of a row summing to `sum`: floors of exact shares, then the residue by largest
/// remainder when the pool is short.
pub fn weights_for_sum(
    payable: &BTreeMap<u16, u64>,
    pool: &BigUint,
    sum: &BigUint,
) -> (BTreeMap<u16, BigUint>, BigUint) {
    let total: BigUint = payable.values().map(|c| big(*c)).sum();
    let denominator = total.clone().max(pool.clone());
    let mut weights: BTreeMap<u16, BigUint> = BTreeMap::new();
    let mut lost: BTreeMap<u16, BigUint> = BTreeMap::new();
    for (uid, claim) in payable {
        let (floor, remainder) = (big(*claim) * sum).div_rem(&denominator);
        weights.insert(*uid, floor);
        lost.insert(*uid, remainder);
    }
    let mut residue = sum - weights.values().sum::<BigUint>();
    if total > *pool {
        // In rounds. A round serves everybody who may still take one more (below the top weight
        // and below the weight that pays the claim in full, `claim x sum / pool`), whoever lost
        // the most first, until the residue is gone or a round serves nobody.
        while !residue.is_zero() {
            let mut round: Vec<u16> = payable
                .keys()
                .copied()
                .filter(|uid| {
                    let next = &weights[uid] + BigUint::one();
                    next <= big(u64::from(TOP)) && next * pool <= big(payable[uid]) * sum
                })
                .collect();
            if round.is_empty() {
                break;
            }
            // Whole rounds at once: while every uid in the round can take k more and the residue
            // covers k rounds, k rounds serve the same uids one each, in any order. Only the
            // last, partial round needs the order. (One round at a time took 11 s on a case with
            // a few takers and a residue of thousands.)
            let n = big(round.len() as u64);
            let headroom = |uid: &u16| {
                let by_top = big(u64::from(TOP)) - &weights[uid];
                let by_claim = (big(payable[uid]) * sum) / pool - &weights[uid];
                by_top.min(by_claim)
            };
            let k = round.iter().map(headroom).min().unwrap().min(&residue / &n);
            if !k.is_zero() {
                for uid in &round {
                    *weights.get_mut(uid).unwrap() += &k;
                }
                residue -= k * n;
                continue;
            }
            round.sort_by(|a, b| {
                lost[b].cmp(&lost[a]).then(payable[b].cmp(&payable[a])).then(a.cmp(b))
            });
            for uid in round {
                if residue.is_zero() {
                    break;
                }
                *weights.get_mut(&uid).unwrap() += BigUint::one();
                residue -= BigUint::one();
            }
        }
    }
    (weights, residue)
}

fn as_row(weights: &BTreeMap<u16, BigUint>, burn: &BigUint) -> Option<Row> {
    let mut entries = Vec::new();
    for (uid, weight) in weights {
        let weight = weight.to_u16()?;
        if weight > 0 {
            entries.push((*uid, weight));
        }
    }
    Some(Row { entries, burn: burn.to_u16()? })
}

/// Checks a row produced for `case` against the reference. `Err` says what is wrong.
pub fn check(case: &Case, got: &Row) -> Result<(), String> {
    let pool = pool_units(case);
    let payable = payable(case);
    let total: BigUint = payable.values().map(|c| big(*c)).sum();
    let top = big(u64::from(TOP));
    let got_sum: BigUint =
        got.entries.iter().map(|(_, w)| big(u64::from(*w))).sum::<BigUint>() + big(got.burn.into());
    if pool.is_zero() || total.is_zero() {
        let all_burn = Row { entries: Vec::new(), burn: TOP as u16 };
        return if *got == all_burn { Ok(()) } else { Err(format!("want all burn, got {got:?}")) };
    }
    let denominator = total.clone().max(pool.clone());
    let sum = if case.yuma {
        let largest = big(*payable.values().max().unwrap());
        let miner_sum = (&top * &denominator).div_ceil(&largest);
        let (_, burn) = weights_for_sum(&payable, &pool, &miner_sum);
        if burn <= top {
            miner_sum
        } else {
            // The burn is the largest entry. Any sum with burn exactly at the top and one more
            // pushing it over is accepted: take the row's own sum and check that it is one.
            if got.burn != TOP as u16 {
                return Err(format!("burn should be the top weight, got {}", got.burn));
            }
            if got_sum >= miner_sum {
                return Err("sum at or past the point where a miner hits the top".into());
            }
            let next = &got_sum + BigUint::one();
            let floors: BigUint = payable.values().map(|c| big(*c) * &next / &denominator).sum();
            if &next - floors <= top {
                return Err("one more weight step would still fit: sum not maximal".into());
            }
            got_sum.clone()
        }
    } else {
        top.clone()
    };
    let (weights, burn) = weights_for_sum(&payable, &pool, &sum);
    let want = as_row(&weights, &burn).ok_or("reference weights do not fit 16 bits")?;
    if *got != want {
        return Err(format!(
            "row differs from the reference at sum {sum}:\n got {got:?}\nwant {want:?}"
        ));
    }
    properties(case, got, &payable, &pool, &got_sum)
}

/// What must hold of any acceptable row, checked on the row itself with exact integers.
fn properties(
    case: &Case,
    got: &Row,
    payable: &BTreeMap<u16, u64>,
    pool: &BigUint,
    sum: &BigUint,
) -> Result<(), String> {
    let top = big(u64::from(TOP));
    let total: BigUint = payable.values().map(|c| big(*c)).sum();
    let denominator = total.clone().max(pool.clone());
    let weight_of: BTreeMap<u16, u16> = got.entries.iter().copied().collect();
    if weight_of.len() != got.entries.len() || !got.entries.is_sorted() {
        return Err("entries not sorted and unique".into());
    }
    let largest = got.entries.iter().map(|(_, w)| *w).max().unwrap_or(0).max(got.burn);
    if case.yuma && u32::from(largest) != TOP {
        return Err(format!("Yuma row not max-upscaled: largest {largest}"));
    }
    if !case.yuma && *sum != top {
        return Err(format!("Null row sums to {sum}"));
    }
    for (uid, weight) in &got.entries {
        if !payable.contains_key(uid) {
            return Err(format!("uid {uid} has weight {weight} but may not be paid"));
        }
    }
    let mut by_claim: Vec<(u64, u16)> = Vec::new();
    for (uid, claim) in payable {
        let weight = big(u64::from(weight_of.get(uid).copied().unwrap_or(0)));
        if &weight * pool > big(*claim) * sum {
            return Err(format!("uid {uid}: weight {weight} pays past claim {claim}"));
        }
        // Paid, rounded down, is within one weight step and one unit of the exact share.
        let paid = pool * &weight / sum;
        let share = big(*claim) * pool / &denominator;
        if &paid + pool / sum + BigUint::one() < share {
            return Err(format!("uid {uid}: paid {paid} is more than a step below share {share}"));
        }
        by_claim.push((*claim, weight_of.get(uid).copied().unwrap_or(0)));
    }
    by_claim.sort_unstable();
    if !by_claim.windows(2).all(|pair| pair[0].1 <= pair[1].1) {
        return Err("a larger claim has a smaller weight".into());
    }
    let mut spread: BTreeMap<u64, (u16, u16)> = BTreeMap::new();
    for (claim, weight) in &by_claim {
        let range = spread.entry(*claim).or_insert((*weight, *weight));
        *range = (range.0.min(*weight), range.1.max(*weight));
    }
    if spread.values().any(|(least, most)| most - least > 1) {
        return Err("equal claims differ by more than one weight".into());
    }
    Ok(())
}

/// `floor(a x b / d)` the obvious way, for checking the 192-bit helper.
pub fn mul_div_floor(a: u64, b: u128, d: u128) -> Option<u128> {
    if d == 0 {
        return None;
    }
    (big(a) * BigUint::from(b) / BigUint::from(d)).to_u128()
}
