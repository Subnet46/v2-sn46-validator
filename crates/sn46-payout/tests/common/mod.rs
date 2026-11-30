//! Shared by the test files: short constructors, and `build`, which checks every row a test makes
//! against the independent reference in `fuzz/reference.rs`.

#![allow(dead_code, clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]

use sn46_payout::chain::{max_upscale, realised, value};
use sn46_payout::row::{Built, Claim, RowInputs, row_from_claims};
use sn46_types::epoch::{ConsensusMode, Pool, PoolInputs};
use sn46_types::ids::Uid;
use sn46_types::units::{Owed, Units};

#[path = "../../fuzz/reference.rs"]
pub mod reference;

pub const TOP: u16 = u16::MAX;
pub const MODES: [ConsensusMode; 2] = [ConsensusMode::Yuma, ConsensusMode::Null];

pub fn uid(n: u16) -> Uid {
    Uid::new(n)
}
pub fn owed(n: u64) -> Owed {
    Owed::new(Units::new(n))
}
/// A pool worth exactly `units`: that many rao at one unit per rao.
pub fn pool_of(units: u64) -> Pool {
    Pool::new(PoolInputs { alpha_rao: units, units_per_alpha: 1_000_000_000 })
}
/// `list` with every later claim for a UID already named dropped: a row refuses two (P9).
pub fn distinct(list: Vec<(u16, u64)>) -> Vec<(u16, u64)> {
    let mut seen = std::collections::BTreeSet::new();
    list.into_iter().filter(|(uid, _)| seen.insert(*uid)).collect()
}
pub fn claims(list: &[(u16, u64)]) -> Vec<Claim> {
    list.iter().map(|(u, amount)| Claim { uid: uid(*u), amount: owed(*amount) }).collect()
}

/// Builds a row and checks it: against the reference, that the chain's max-upscale leaves it
/// alone in both modes (P1), and that what it pays (in rao, valued at the pool's price) never
/// exceeds a claim.
pub fn build(mode: ConsensusMode, pool: Pool, burn: u16, list: &[(u16, u64)]) -> Built {
    let claims = claims(list);
    let built =
        row_from_claims(&RowInputs { mode, pool, burn_uid: uid(burn), claims: &claims }).unwrap();
    let case = reference::Case {
        yuma: mode == ConsensusMode::Yuma,
        alpha_rao: pool.alpha_rao(),
        units_per_alpha: pool.units_per_alpha(),
        burn_uid: burn,
        claims: list.to_vec(),
    };
    let got = reference::Row {
        entries: built.row.entries().iter().map(|(u, w)| (u.get(), *w)).collect(),
        burn: built.row.burn().1,
    };
    if let Err(why) = reference::check(&case, &got) {
        panic!("{why}\ncase {case:?}");
    }
    let mut weights: Vec<u16> = built.row.entries().iter().map(|(_, w)| *w).collect();
    weights.push(built.row.burn().1);
    assert_eq!(max_upscale(&weights), weights, "the chain's rescale would change the row");
    let paid = realised(&built.row, pool.alpha_rao());
    for (payee, rao) in &paid.miners {
        let claim = list.iter().find(|(u, _)| *u == payee.get()).unwrap().1;
        assert!(value(*rao, pool.units_per_alpha()).get() <= claim, "paid past the claim");
    }
    built
}

/// The weights of `uids` in a built row.
pub fn weights(built: &Built, uids: &[u16]) -> Vec<u16> {
    uids.iter().map(|u| built.row.weight_of(uid(*u))).collect()
}

/// A small deterministic generator, so the random tests need no dependency and never change.
pub struct Lcg(pub u64);
impl Lcg {
    pub fn next(&mut self) -> u64 {
        self.0 =
            self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        let mut x = self.0;
        x ^= x >> 33;
        x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
        x ^ (x >> 33)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    /// Skewed towards the sizes that matter: tiny, around a weight step, large, near the top.
    pub fn amount(&mut self) -> u64 {
        match self.below(8) {
            0 => 0,
            1 => self.below(4),
            2 => self.below(1_000),
            3 => self.below(100_000_000),
            4 => self.below(1 << 40),
            5 => self.next() >> 8,
            6 => u64::MAX - self.below(3),
            _ => self.below(70_000),
        }
    }
}

// ------------------------------------------------------------------ summaries and epochs

use sn46_payout::summary::{Context, Metagraph, MinerInput, Payee};
use sn46_types::epoch::{ModelLine, Watermarks};
use sn46_types::ids::{Block, EpochId, Hotkey, Model, Netuid, Network, RateVersion};
use sn46_types::units::{PerToken, Rate, RateCard, TokenCounts, Tokens};

pub fn hotkey(n: u16) -> Hotkey {
    let mut key = [0u8; 32];
    key[0] = (n >> 8) as u8;
    key[1] = n as u8;
    Hotkey::from_public_key(key)
}
/// Epoch `n` of a subnet with tempo 360.
pub fn epoch(n: u64) -> EpochId {
    let (start, end) = (Block::new(n * 361), Block::new(n * 361 + 360));
    EpochId::new(Network::Local, Netuid::new(46), start, end).unwrap()
}
/// The launch card ($0.30 / $0.006 / $1.20 per 1M to the miner) and a later, dearer version.
pub fn rate_cards() -> Vec<RateCard> {
    let card = |version, prompt, cached, completion| {
        let payout = Rate::new(PerToken { prompt, cached, completion }).unwrap();
        let price = Rate::new(PerToken {
            prompt: prompt + prompt / 10,
            cached: cached + cached / 10,
            completion: completion + completion / 10,
        })
        .unwrap();
        RateCard::new(RateVersion::new(version), Model::DeepSeekV41Flash, price, payout).unwrap()
    };
    vec![card(1, 3_000, 60, 12_000), card(2, 4_000, 80, 16_000)]
}
/// One model line on card 1 that is owed `amount`, with enough completion tokens to justify it.
pub fn model_line(amount: u64) -> ModelLine {
    ModelLine {
        model: Model::DeepSeekV41Flash,
        rate: RateVersion::new(1),
        requests: 1,
        tokens: Tokens::new(TokenCounts {
            prompt: 0,
            cached: 0,
            completion: amount.div_ceil(12_000),
            reasoning: 0,
        })
        .unwrap(),
        owed: owed(amount),
    }
}
/// A miner who held UID `n` under hotkey `n`, carrying `balance` and earning `earned` this epoch.
pub fn miner(n: u16, balance: u64, earned: u64) -> MinerInput {
    MinerInput {
        hotkey: hotkey(n),
        last_uid: uid(n),
        balance_before: owed(balance),
        models: if earned == 0 { vec![] } else { vec![model_line(earned)] },
    }
}
/// Hotkey `n` holds UID `n` for each `n`; UID 0 is the owner's and is where the burn goes.
pub fn metagraph(uids: &[u16]) -> Metagraph {
    let mut payees: Vec<Payee> = uids
        .iter()
        .map(|n| Payee { hotkey: hotkey(*n), uid: uid(*n), owner_coldkey: false })
        .collect();
    payees.push(Payee { hotkey: hotkey(0), uid: uid(0), owner_coldkey: true });
    Metagraph::new(payees).unwrap()
}
pub fn context<'a>(
    n: u64,
    mode: ConsensusMode,
    pool: Pool,
    metagraph: &'a Metagraph,
    rates: &'a [RateCard],
) -> Context<'a> {
    Context {
        epoch: epoch(n),
        pay_epoch: epoch(n + 1),
        mode,
        watermarks: Watermarks::new(0, 0).unwrap(),
        top_ups: &[],
        previous: [0; 32],
        pool,
        burn_uid: uid(0),
        metagraph,
        rates,
    }
}
