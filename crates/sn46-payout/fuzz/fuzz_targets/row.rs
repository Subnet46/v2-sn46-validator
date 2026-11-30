//! Any claims and any pool, in both consensus modes: the row equals the one an independent
//! big-integer reference builds; the row survives the chain's max-upscale unchanged in both modes
//! (P1: one shape, the mode only labels it); what
//! the chain would pay (in rao, valued at the pool's price) never exceeds a claim and adds up to
//! the pool; two claims for one UID (not the burn UID) are refused (P9), and the excluded claims
//! are exactly the burn UID's; the order of the
//! claims does not matter, nor does a claim of nothing or one for the burn UID, nor the unit
//! (claims and pool times k give the same row); and the Null row equals the Yuma row.
#![no_main]
use std::collections::BTreeMap;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use sn46_payout::PAYEES_MAX;
use sn46_payout::chain::{max_upscale, realised, value};
use sn46_payout::row::{BuildError, Built, Claim, Exclusion, RowInputs, row_from_claims};
use sn46_types::epoch::{ConsensusMode, Pool, PoolInputs};
use sn46_types::ids::Uid;
use sn46_types::units::{Owed, Units};

#[path = "../reference.rs"]
mod reference;
#[path = "../shapes.rs"]
mod shapes;

#[derive(Arbitrary, Debug)]
struct Input {
    hint: u64,
    burn_uid: u8,
    pool: shapes::PoolShape,
    claims: Vec<shapes::ClaimShape>,
    shuffle: u64,
}

fn build(
    mode: ConsensusMode,
    pool: Pool,
    burn_uid: u16,
    claims: &[Claim],
) -> Result<Built, BuildError> {
    row_from_claims(&RowInputs { mode, pool, burn_uid: Uid::new(burn_uid), claims })
}

fn check(case: &reference::Case, pool: Pool, claims: &[Claim], shuffle: u64) {
    let mode = if case.yuma { ConsensusMode::Yuma } else { ConsensusMode::Null };
    let built = build(mode, pool, case.burn_uid, claims);
    if claims.len() > PAYEES_MAX {
        assert_eq!(built, Err(BuildError::TooManyClaims));
        return;
    }
    let built = built.unwrap();
    let got = reference::Row {
        entries: built.row.entries().iter().map(|(uid, w)| (uid.get(), *w)).collect(),
        burn: built.row.burn().1,
    };
    if let Err(why) = reference::check(case, &got) {
        panic!("{why}");
    }
    // Who is excluded, and why: only the burn UID's claims (duplicates were refused before).
    let mut times: BTreeMap<u16, u32> = BTreeMap::new();
    for (uid, _) in &case.claims {
        *times.entry(*uid).or_default() += 1;
    }
    let barred = case.claims.iter().filter(|(uid, _)| *uid == case.burn_uid);
    assert_eq!(built.excluded.len(), barred.count());
    for out in &built.excluded {
        assert_eq!(out.reason, Exclusion::BurnUid);
        assert_eq!(out.claim.uid.get(), case.burn_uid);
    }
    // The chain: store, apportion in rao, value at the pool's price.
    let mut weights: Vec<u16> = built.row.entries().iter().map(|(_, w)| *w).collect();
    weights.push(built.row.burn().1);
    assert_eq!(max_upscale(&weights), weights, "the chain's rescale changed the row");
    assert_eq!(built.row.mode(), mode);
    let other = if case.yuma { ConsensusMode::Null } else { ConsensusMode::Yuma };
    let twin = build(other, pool, case.burn_uid, claims).unwrap();
    assert_eq!((twin.row.entries(), twin.row.burn()), (built.row.entries(), built.row.burn()));
    let paid = realised(&built.row, pool.alpha_rao());
    let claim_of: BTreeMap<u16, u64> = case.claims.iter().copied().collect();
    let mut out = u128::from(paid.burned) + u128::from(paid.dust);
    for (uid, rao) in &paid.miners {
        out += u128::from(*rao);
        let credited = value(*rao, pool.units_per_alpha()).get();
        assert!(credited <= claim_of[&uid.get()], "uid {uid:?} credited {credited} past its claim");
    }
    assert_eq!(out, u128::from(pool.alpha_rao()));
    // Order: rotate and reverse.
    if !claims.is_empty() {
        let mut other = claims.to_vec();
        other.rotate_left((shuffle % claims.len() as u64) as usize);
        if shuffle & 1 == 1 {
            other.reverse();
        }
        assert_eq!(build(mode, pool, case.burn_uid, &other).unwrap(), built);
    }
    if claims.len() + 2 > PAYEES_MAX {
        return;
    }
    // A claim of nothing and a claim for the burn UID change nothing in the row.
    let unused = (0..=u16::MAX).find(|uid| !times.contains_key(uid) && *uid != case.burn_uid);
    let mut padded = claims.to_vec();
    padded.push(claim(unused.unwrap(), 0));
    padded.push(claim(case.burn_uid, shuffle));
    assert_eq!(build(mode, pool, case.burn_uid, &padded).unwrap().row, built.row);
    // Units do not matter: every claim and the pool times k is the same row.
    let k = 2 + shuffle % 7;
    let scaled: Option<Vec<Claim>> = case
        .claims
        .iter()
        .map(|(uid, amount)| amount.checked_mul(k).map(|amount| claim(*uid, amount)))
        .collect();
    if let (Some(scaled), Some(alpha_rao), shapes::ONE_UNIT_PER_RAO) =
        (scaled, pool.alpha_rao().checked_mul(k), pool.units_per_alpha())
    {
        let bigger = Pool::new(PoolInputs { alpha_rao, units_per_alpha: shapes::ONE_UNIT_PER_RAO });
        assert_eq!(build(mode, bigger, case.burn_uid, &scaled).unwrap().row, built.row);
    }
}

fn claim(uid: u16, amount: u64) -> Claim {
    Claim { uid: Uid::new(uid), amount: Owed::new(Units::new(amount)) }
}

/// With `SN46_PAYOUT_FUZZ_SMALL` set, at most 40 claims per case: about a hundred times more
/// cases per second, for the corner cases that do not need a crowd. Use a corpus of its own.
fn claims_max() -> usize {
    static SMALL: std::sync::LazyLock<bool> =
        std::sync::LazyLock::new(|| std::env::var_os("SN46_PAYOUT_FUZZ_SMALL").is_some());
    if *SMALL { 40 } else { PAYEES_MAX + 2 }
}

/// P9: claims naming one UID twice (other than the burn UID) are refused whole. Returns the claims
/// with every later repeat of such a UID dropped, so the rest of the target still runs.
fn refuse_twice(pairs: Vec<(u16, u64)>, burn_uid: u16, pool: Pool) -> Vec<(u16, u64)> {
    let mut seen = std::collections::BTreeSet::new();
    let twice = pairs.iter().any(|(uid, _)| *uid != burn_uid && !seen.insert(*uid));
    if !twice {
        return pairs;
    }
    let claims: Vec<Claim> = pairs.iter().map(|(uid, amount)| claim(*uid, *amount)).collect();
    let want = if claims.len() > PAYEES_MAX {
        BuildError::TooManyClaims
    } else {
        BuildError::DuplicateUid
    };
    for mode in [ConsensusMode::Yuma, ConsensusMode::Null] {
        assert_eq!(build(mode, pool, burn_uid, &claims), Err(want));
    }
    let mut kept = std::collections::BTreeSet::new();
    pairs.into_iter().filter(|(uid, _)| *uid == burn_uid || kept.insert(*uid)).collect()
}

fuzz_target!(|input: Input| {
    let burn_uid = u16::from(input.burn_uid % 24);
    let pairs = shapes::resolve_claims(&input.claims, input.hint, claims_max());
    let total: u128 = pairs.iter().map(|(_, amount)| u128::from(*amount)).sum();
    let (alpha_rao, units_per_alpha) = input.pool.resolve(total, input.hint);
    let pool = Pool::new(PoolInputs { alpha_rao, units_per_alpha });
    let pairs = refuse_twice(pairs, burn_uid, pool);
    let claims: Vec<Claim> = pairs
        .iter()
        .map(|(uid, amount)| Claim { uid: Uid::new(*uid), amount: Owed::new(Units::new(*amount)) })
        .collect();
    for yuma in [true, false] {
        let case =
            reference::Case { yuma, alpha_rao, units_per_alpha, burn_uid, claims: pairs.clone() };
        check(&case, pool, &claims, input.shuffle);
    }
});
