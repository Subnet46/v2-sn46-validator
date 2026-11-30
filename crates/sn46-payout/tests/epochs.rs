//! Many epochs in a row: conservation to the unit, how long dust waits, and how far ties drift.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]

mod common;

use std::collections::BTreeMap;

use common::{
    Lcg, MODES, context, epoch, hotkey, metagraph, miner, owed, pool_of, rate_cards, uid,
};
use sn46_payout::carry::top_up;
use sn46_payout::chain::{Realised, realised};
use sn46_payout::summary::{
    Context, LinkInputs, Metagraph, Settlement, WriteOffReason, audit, audit_link, build_summary,
    settle_epoch,
};
use sn46_types::epoch::ConsensusMode::{self, Null, Yuma};
use sn46_types::epoch::{AlphaRao, Credited, Pool, TopUp};
use sn46_types::ids::Hotkey;
use sn46_types::units::{Owed, RateCard, Units};

/// A ledger of balances driven through build, audit, a simulated chain, settle and link.
struct World {
    mode: ConsensusMode,
    graph: Metagraph,
    rates: Vec<RateCard>,
    epoch_no: u64,
    balances: BTreeMap<Hotkey, Owed>,
    last: Option<Settlement>,
    top_ups: Vec<TopUp>,
    earned: u128,
    applied: u128,
    topped_up: u128,
    written_off: u128,
    excess: u128,
}

impl World {
    fn new(mode: ConsensusMode, uids: &[u16]) -> Self {
        Self {
            mode,
            graph: metagraph(uids),
            rates: rate_cards(),
            epoch_no: 0,
            balances: BTreeMap::new(),
            last: None,
            top_ups: Vec::new(),
            earned: 0,
            applied: 0,
            topped_up: 0,
            written_off: 0,
            excess: 0,
        }
    }
    fn balance(&self, n: u16) -> u64 {
        self.balances.get(&hotkey(n)).map_or(0, |b| b.units().get())
    }
    fn outstanding(&self) -> u128 {
        self.balances.values().map(|b| u128::from(b.units().get())).sum()
    }
    /// One epoch. `earnings` are (miner, units earned). `credit` turns what the row predicts into
    /// what the chain credits each miner, in rao. Returns what each miner was paid, in units.
    fn run(
        &mut self,
        pool: Pool,
        earnings: &[(u16, u64)],
        credit: &mut dyn FnMut(u16, &Realised) -> u64,
    ) -> BTreeMap<u16, u64> {
        self.epoch_no += 1;
        let mut numbers: Vec<u16> = earnings.iter().map(|(n, _)| *n).collect();
        for carried in self.balances.keys() {
            let key = carried.public_key();
            numbers.push(u16::from(key[0]) << 8 | u16::from(key[1]));
        }
        numbers.sort_unstable();
        numbers.dedup();
        let earned =
            |n: u16| earnings.iter().filter(|(m, _)| *m == n).map(|(_, e)| *e).sum::<u64>();
        let miners: Vec<_> = numbers
            .iter()
            .filter(|n| self.balance(**n) > 0 || earned(**n) > 0)
            .map(|n| miner(*n, self.balance(*n), earned(*n)))
            .collect();
        let ctx = Context {
            top_ups: &self.top_ups,
            ..context(self.epoch_no, self.mode, pool, &self.graph, &self.rates)
        };
        let built = build_summary(&ctx, miners).unwrap();
        let audited = audit(&built.summary, &ctx).unwrap();
        assert_eq!(audited.row, built.row);
        if let Some(last) = &self.last {
            let link = LinkInputs { settlement: last, next: &built.summary };
            assert_eq!(audit_link(&link), Ok(()));
        }
        let predicted = realised(&built.row, pool.alpha_rao());
        let per_miner: Vec<(Hotkey, AlphaRao)> =
            numbers.iter().map(|n| (hotkey(*n), AlphaRao::new(credit(*n, &predicted)))).collect();
        // Read at the end of the pay epoch, the one after the work (C4).
        let paid_at = epoch(self.epoch_no + 1);
        let credited = Credited::new(paid_at, per_miner, AlphaRao::ZERO).unwrap();
        let earlier = self.last.as_ref();
        let settlement =
            settle_epoch(&built.summary, &built.standings, &credited, earlier).unwrap();
        let mut paid = BTreeMap::new();
        for (line, settled) in built.summary.miners.iter().zip(&settlement.lines) {
            self.earned += u128::from(line.owed.units().get());
            self.applied += u128::from(settled.carried.applied.units().get());
            self.excess += u128::from(settled.carried.excess.get());
            self.balances.insert(line.hotkey, settled.carried_forward());
            self.written_off +=
                settled.written_off.map_or(0, |off| u128::from(off.amount.units().get()));
            paid.insert(line.uid.get(), settled.carried.applied.units().get());
        }
        self.balances.retain(|_, balance| *balance != Owed::ZERO);
        self.last = Some(settlement);
        self.top_ups.clear();
        // The books: everything ever earned is paid, topped up, written off or still owed.
        assert_eq!(
            self.earned,
            self.applied + self.topped_up + self.written_off + self.outstanding()
        );
        paid
    }
    /// Pays up to `cash` of a miner's balance in cash before the next epoch.
    fn top_up(&mut self, n: u16, cash: u64) {
        let Some(balance) = self.balances.get_mut(&hotkey(n)) else { return };
        let paid = top_up(*balance, Units::new(cash));
        *balance = paid.balance_after;
        self.topped_up += u128::from(paid.paid.units().get());
        if paid.paid != Owed::ZERO {
            self.top_ups.push(TopUp { hotkey: hotkey(n), amount: paid.paid });
        }
        self.balances.retain(|_, balance| *balance != Owed::ZERO);
    }
}

/// The chain pays exactly what the row predicts.
fn honest(n: u16, predicted: &Realised) -> u64 {
    predicted.paid_to(uid(n))
}

#[test]
fn conservation_across_1000_random_epochs() {
    for mode in MODES {
        let mut random = Lcg(1_000 + mode as u64);
        let uids: Vec<u16> = (1..=40).collect();
        let mut world = World::new(mode, &uids);
        for round in 0..1_000u64 {
            let earners = random.below(12);
            let earnings: Vec<(u16, u64)> = (0..earners)
                .map(|_| (1 + random.below(44) as u16, random.amount() >> 14))
                .filter(|(_, e)| *e > 0)
                .collect();
            // Rich, short, tiny and empty pools; one unit per rao or the experiment's price.
            let rao = [random.amount() >> 3, random.below(1 << 36), random.below(9), 0]
                [round as usize % 4];
            let price = if round % 3 == 0 { 4_544_000_000 } else { 1_000_000_000 };
            let pool =
                Pool::new(sn46_types::epoch::PoolInputs { alpha_rao: rao, units_per_alpha: price });
            // Honest; a few rao off either way; nothing landed; somebody else's row.
            let behaviour = random.below(6);
            let mut noise = Lcg(round);
            let mut credit = |n: u16, predicted: &Realised| match behaviour {
                0..=2 => honest(n, predicted),
                3 => (honest(n, predicted) + noise.below(15)).saturating_sub(7),
                4 => 0,
                _ => noise.below(rao / 8 + 1),
            };
            world.run(pool, &earnings, &mut credit);
            if round % 7 == 0 {
                let lucky = 1 + random.below(44) as u16;
                world.top_up(lucky, random.amount());
            }
        }
        assert!(
            world.applied > 0 && world.topped_up > 0 && world.excess > 0,
            "every path was taken"
        );
        let accounted = world.applied + world.topped_up + world.written_off;
        assert_eq!(world.earned, accounted + world.outstanding());
    }
}

#[test]
fn an_honest_chain_never_credits_past_a_claim() {
    for mode in MODES {
        let mut random = Lcg(77);
        let uids: Vec<u16> = (1..=20).collect();
        let mut world = World::new(mode, &uids);
        for round in 0..400u64 {
            let earnings: Vec<(u16, u64)> =
                (1..=20).map(|n| (n, random.amount() >> 6)).filter(|(_, e)| *e > 0).collect();
            let price = [1_000_000_000, 4_544_000_000, 1, 999_999_999_999][round as usize % 4];
            // Only pools whose value fits can be published (a saturated one does not read back),
            // so oversized draws are shrunk until they fit.
            let mut inputs = sn46_types::epoch::PoolInputs {
                alpha_rao: random.amount() >> 2,
                units_per_alpha: price,
            };
            while Pool::try_new(inputs).is_err() {
                inputs.alpha_rao >>= 1;
            }
            let pool = Pool::new(inputs);
            world.run(pool, &earnings, &mut honest);
        }
        assert_eq!(world.excess, 0, "the row itself never pays past a claim");
        assert!(world.applied > 0);
    }
}

/// A pool where a weight of a row summing to 65,535 is worth exactly 100 units, and the burn is
/// nearly all of it. Rows are built max-upscaled in both modes (P1), so they sum to 65,536 here
/// and a weight is worth 99.998 units.
const STEP: u64 = 100;
fn stepped_pool() -> Pool {
    pool_of(65_535 * STEP)
}

#[test]
fn a_tiny_earner_is_paid_as_soon_as_the_balance_reaches_one_weight_step() {
    // One unit earned per epoch. Nothing is paid until the balance is one step (100 units), then
    // the whole balance to within a unit: the row sums to 65,536 and one weight is worth 99.998
    // units (both modes, P1).
    for mode in MODES {
        let mut world = World::new(mode, &[1]);
        let mut payments = 0;
        for round in 1..=250u64 {
            let claim = world.balance(1) + 1;
            let paid = world.run(stepped_pool(), &[(1, 1)], &mut honest)[&1];
            if claim < STEP {
                assert_eq!(paid, 0, "{mode:?} epoch {round}");
            } else {
                assert_eq!(paid, STEP - 1, "{mode:?} epoch {round}");
                payments += 1;
            }
            assert_eq!(world.balance(1), claim - paid);
        }
        assert_eq!(payments, 2);
    }
}

#[test]
fn dust_below_one_step_waits_30_idle_epochs_then_is_written_off() {
    // P2. 99 units and no further earnings: never paid by a row while the pool stays this size.
    for mode in MODES {
        let mut world = World::new(mode, &[1, 2]);
        world.run(stepped_pool(), &[(1, 99), (2, 5_000)], &mut honest);
        // The epoch it was earned in is not idle; 29 idle epochs leave it waiting...
        for _ in 0..29 {
            let paid = world.run(stepped_pool(), &[(2, 5_000)], &mut honest);
            assert_eq!(paid[&1], 0);
            assert_eq!(world.balance(1), 99);
        }
        assert_eq!(world.written_off, 0);
        // ...the 30th writes it off, and the next summary has no line for it.
        world.run(stepped_pool(), &[(2, 5_000)], &mut honest);
        assert_eq!((world.balance(1), world.written_off), (0, 99), "{mode:?}");
        let last = world.last.as_ref().unwrap();
        let line = last.lines.iter().find(|l| l.hotkey == hotkey(1)).unwrap();
        assert_eq!(line.idle_epochs, 30);
        assert_eq!(line.written_off.map(|off| off.why), Some(WriteOffReason::Idle));
    }
}

#[test]
fn a_returning_miner_keeps_its_dust_and_a_larger_pool_step_pays_it() {
    let mut world = World::new(Null, &[1, 2]);
    world.run(stepped_pool(), &[(1, 99), (2, 5_000)], &mut honest);
    for _ in 0..29 {
        world.run(stepped_pool(), &[(2, 5_000)], &mut honest);
    }
    // Earning one unit in the 30th epoch resets the count: 100 units, a whole step, paid.
    let paid = world.run(stepped_pool(), &[(1, 1), (2, 5_000)], &mut honest);
    assert_eq!((paid[&1], world.balance(1), world.written_off), (99, 1, 0));
    // A balance of one step or more is never written off, however long it is idle: here the
    // pool shrinks so 99 units are worth a whole step, and the row pays them.
    let mut world = World::new(Yuma, &[1, 2]);
    world.run(stepped_pool(), &[(1, 99), (2, 5_000)], &mut honest);
    let paid = world.run(pool_of(65_535 * 99), &[], &mut honest);
    assert_eq!((paid[&1], world.balance(1)), (98, 1));
    // ...or by a cash top-up, before the window closes.
    let mut world = World::new(Null, &[1]);
    world.run(stepped_pool(), &[(1, 99)], &mut honest);
    world.top_up(1, 99);
    assert_eq!(world.outstanding(), 0);
}

#[test]
fn a_deregistered_miners_dust_is_written_off_at_once_and_larger_balances_wait() {
    // Miner 3 earns 99 units (below one step) and miner 4 5,000 (above it); then both leave.
    let mut world = World::new(Yuma, &[1, 3, 4]);
    world.run(stepped_pool(), &[(1, 7_000), (3, 99), (4, 5_000)], &mut |_, _| 0);
    world.graph = metagraph(&[1]);
    world.run(stepped_pool(), &[(1, 7_000)], &mut honest);
    let last = world.last.as_ref().unwrap();
    let line = |n| last.lines.iter().find(|l| l.hotkey == hotkey(n)).unwrap();
    assert_eq!(
        line(3).written_off.map(|off| (off.amount, off.why)),
        Some((owed(99), WriteOffReason::Deregistered))
    );
    assert_eq!(line(4).written_off, None, "above one step: kept for a top-up");
    assert_eq!((world.balance(3), world.balance(4)), (0, 5_000));
    // The next summary links: the written-off balance is not "dropped".
    world.run(stepped_pool(), &[(1, 7_000)], &mut honest);
}

#[test]
fn how_long_a_claim_waits_and_how_much_is_ever_stranded() {
    // While the pool covers the claims: a miner earning `rate` per epoch is first paid within
    // ceil(step / rate) epochs, and never carries a whole step plus a unit after being paid.
    for mode in MODES {
        for rate in [1u64, 3, 7, 33, 99, 100, 101, 250] {
            let mut world = World::new(mode, &[1, 2, 3]);
            let bound = STEP.div_ceil(rate);
            let mut first_paid = None;
            for round in 1..=3 * bound + 3 {
                let earnings = [(1, rate), (2, 40_000), (3, 123_456)];
                let paid = world.run(stepped_pool(), &earnings, &mut honest);
                if paid[&1] > 0 && first_paid.is_none() {
                    first_paid = Some(round);
                }
                assert!(
                    world.balance(1) < STEP + 1,
                    "stranded {} at {rate}/epoch",
                    world.balance(1)
                );
                assert!(world.balance(2) < STEP + 1 && world.balance(3) < STEP + 1);
            }
            assert!(
                first_paid.unwrap() <= bound,
                "{mode:?} rate {rate}: first paid {first_paid:?}"
            );
        }
    }
}

#[test]
fn at_launch_size_nobody_is_left_more_than_a_tenth_of_a_cent() {
    // 256 miners, a pool of 147.6 alpha at $0.4544 ($67.07) per epoch, each miner earning between
    // nothing and $0.05 per epoch (so the pool covers the claims), 200 epochs. One Null weight
    // step is $0.00102 = 10,234,140 units; a Yuma step is a little smaller.
    let pool = Pool::new(sn46_types::epoch::PoolInputs {
        alpha_rao: 147_600_000_000,
        units_per_alpha: 4_544_000_000,
    });
    let step = 670_694_400_000 / 65_535 + 4 + 3;
    for mode in MODES {
        let uids: Vec<u16> = (1..=256).collect();
        let mut world = World::new(mode, &uids);
        let mut random = Lcg(256);
        let mut worst = 0;
        for _ in 0..200 {
            let earnings: Vec<(u16, u64)> = uids
                .iter()
                .map(|n| (*n, if random.below(4) == 0 { 0 } else { random.below(500_000_000) }))
                .filter(|(_, e)| *e > 0)
                .collect();
            world.run(pool, &earnings, &mut honest);
            worst = worst.max(uids.iter().map(|n| world.balance(*n)).max().unwrap());
            assert!(worst <= step, "{mode:?}: {worst} units left with one miner");
            assert!(world.outstanding() <= 256 * u128::from(step));
        }
        assert_eq!(world.excess, 0);
        // About half a step is outstanding per miner on average.
        let outstanding = world.outstanding();
        assert!(
            outstanding > 64 * u128::from(step) && outstanding < 192 * u128::from(step),
            "{outstanding}"
        );
    }
}

#[test]
fn equal_earners_never_drift_apart_by_more_than_a_step() {
    // Seven miners earning the same against a pool that is always short: ties are broken towards
    // the lower UID every epoch, and the carried balance evens it out.
    for mode in MODES {
        let mut world = World::new(mode, &[1, 2, 3, 4, 5, 6, 7]);
        let mut paid_total = [0u64; 7];
        let pool = pool_of(3_000);
        for _ in 0..1_000 {
            let earnings: Vec<(u16, u64)> = (1..=7).map(|n| (n, 1_000)).collect();
            let paid = world.run(pool, &earnings, &mut honest);
            for n in 1..=7u16 {
                paid_total[usize::from(n) - 1] += paid.get(&n).copied().unwrap_or(0);
            }
            let (most, least) =
                (paid_total.iter().max().unwrap(), paid_total.iter().min().unwrap());
            assert!(most - least <= 1, "{mode:?}: {paid_total:?}");
        }
        // Six sevenths of the pool is used every epoch (7 x floor(3000/7) = 2,996 of 3,000).
        assert!(paid_total.iter().sum::<u64>() >= 1_000 * 2_996);
    }
}

#[test]
fn a_pool_that_stays_short_only_ever_grows_the_balances() {
    // 10,000 earned per epoch against a pool of 6,000: the row uses the pool up and the rest
    // piles up. Nothing in the row arithmetic can fix this; it is what cash top-ups are for.
    for mode in MODES {
        let mut world = World::new(mode, &[1, 2]);
        for round in 1..=200u128 {
            world.run(pool_of(6_000), &[(1, 7_000), (2, 3_000)], &mut honest);
            let unpaid = round * 4_000;
            assert!(world.outstanding() >= unpaid && world.outstanding() <= unpaid + 2 * round);
        }
        assert!(
            world.last.as_ref().unwrap().lines.iter().all(|l| l.carried.short.units().get() > 0)
        );
        world.top_up(1, u64::MAX);
        world.top_up(2, u64::MAX);
        assert_eq!(world.outstanding(), 0);
        world.run(pool_of(6_000), &[(1, 7_000), (2, 3_000)], &mut honest);
    }
}

#[test]
fn an_excess_credit_is_not_taken_back_from_later_claims() {
    let mut world = World::new(Yuma, &[1]);
    // Another validator's row pays miner 1 ten times its claim.
    world.run(pool_of(1_000_000), &[(1, 500)], &mut |_, _| 5_000);
    assert_eq!((world.balance(1), world.excess), (0, 4_500));
    // Next epoch the miner's new claim is paid all the same, to within one weight step (16).
    let paid = world.run(pool_of(1_000_000), &[(1, 800)], &mut honest);
    assert!(paid[&1] >= 800 - 16 && paid[&1] <= 800, "{}", paid[&1]);
    assert_eq!(world.excess, 4_500);
}

#[test]
fn in_a_long_shortfall_a_miner_below_one_weight_is_paid_a_smaller_fraction() {
    // Five miners earning from 1,000,000 down to 7 units per epoch against a pool of 40% of the
    // total, 2,000 epochs. The carried balance keeps every claim in proportion to what is still
    // owed, so four of them converge on being paid 40%. The fifth is owed 5 millionths of the
    // total, less than one weight of 65,535 in either mode, for ever: it is only paid when a
    // weight lost to rounding is left for it, which comes to 35% here (both modes, P1).
    // Nothing is lost (the rest is in its balance) but only a cash top-up evens it out.
    let rates = [1_000_000u64, 300_000, 10_000, 100, 7];
    let pool = pool_of(rates.iter().sum::<u64>() * 2 / 5);
    for mode in MODES {
        let mut world = World::new(mode, &[1, 2, 3, 4, 5]);
        let mut paid_total = [0u64; 5];
        for _ in 0..2_000 {
            let earnings: Vec<(u16, u64)> = (1..=5).zip(rates).collect();
            let paid = world.run(pool, &earnings, &mut honest);
            for n in 1..=5u16 {
                paid_total[usize::from(n) - 1] += paid.get(&n).copied().unwrap_or(0);
            }
        }
        let per_mille: Vec<u64> = paid_total
            .iter()
            .zip(rates)
            .map(|(paid, rate)| paid * 1_000 / (rate * 2_000))
            .collect();
        assert_eq!(per_mille, [399, 399, 399, 405, 348], "{mode:?}");
        assert_eq!(world.balance(5), 7 * 2_000 - paid_total[4]);
    }
}
