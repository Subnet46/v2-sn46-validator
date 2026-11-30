//! Many epochs of random earnings, pools, registrations, chain behaviour and cash top-ups, driven
//! through build -> audit -> (simulated chain) -> settle -> link:
//! - conservation, to the unit: everything ever earned == applied credits + top-ups + write-offs
//!   + balances;
//! - a write-off (P2) is a whole balance below one weight step, of a deregistered hotkey or one
//!   idle for 30 epochs, and idle counts run on from the settlement before;
//! - every built summary passes its audit, and each links to the one before; the link refuses a
//!   next summary with one opening balance off by a unit or with a line that carried a balance
//!   dropped;
//! - a chain that pays what the row predicts never credits past a claim (no excess), pays nothing
//!   to a miner the row may not pay, and, when the pool covers the claims, leaves a payable miner
//!   at most one weight step (plus rounding) unpaid;
//! - whatever the chain credits, no balance grows by more than was earned, and the part of it
//!   marked as pool shortfall is the claim less its exact pro-rata share (big-integer reference).
#![no_main]
use std::collections::BTreeMap;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use sn46_payout::carry::top_up;
use sn46_payout::chain::realised;
use sn46_payout::row::pool_value;
use sn46_payout::summary::{
    Context, LinkError, LinkInputs, Metagraph, MinerInput, Payee, Settlement, Standing,
    SummaryError, audit, audit_link, build_summary, settle_epoch,
};
use sn46_types::epoch::{AlphaRao, ConsensusMode, Credited, Pool, PoolInputs, TopUp, Watermarks};
use sn46_types::ids::Hotkey;
use sn46_types::units::{Owed, Units};

#[path = "../reference.rs"]
mod reference;
#[path = "../shapes.rs"]
mod shapes;
#[path = "../world.rs"]
mod world;
use world::{BURN_UID, epoch, hotkey, model_line, number, owed, rate_cards, uid};

const MINERS: u16 = 40;
const EPOCHS_MAX: usize = 48;

#[derive(Arbitrary, Debug)]
enum ChainShape {
    /// Exactly what the row predicts.
    Honest,
    /// A few rao either side, as observed (experiment B: within 7 rao).
    Jitter(u64),
    /// The row never landed.
    Nothing,
    /// Another validator moved the shares: sixteenths of the prediction.
    Scaled(u8),
    /// Anything at all, strangers included.
    Anything(Vec<(u8, u64)>),
}

#[derive(Arbitrary, Debug)]
struct EpochShape {
    earnings: Vec<(u8, shapes::Amount)>,
    pool: shapes::PoolShape,
    chain: ChainShape,
    top_ups: Vec<(u8, shapes::Amount)>,
    /// Register or deregister this miner before the row is built. A miner coming back gets a
    /// different UID.
    toggle: Option<u8>,
    switch_mode: bool,
}

#[derive(Arbitrary, Debug)]
struct Input {
    yuma: bool,
    hint: u64,
    registered: u8,
    epochs: Vec<EpochShape>,
}

#[derive(Default)]
struct Books {
    balances: BTreeMap<u16, u64>,
    last_uid: BTreeMap<u16, u16>,
    /// hotkey number -> UID
    holders: BTreeMap<u16, u16>,
    last: Option<Settlement>,
    top_ups: Vec<TopUp>,
    earned: u128,
    applied: u128,
    topped_up: u128,
    written_off: u128,
}

/// P2, worked out separately: idle counts run on from the settlement before, and a balance is
/// written off exactly when it is below one weight step and the hotkey is deregistered or idle 30.
fn check_write_offs(
    built: &sn46_payout::summary::BuiltEpoch,
    settlement: &Settlement,
    earlier: Option<&Settlement>,
    pool: u128,
) {
    let row_sum = u128::from(built.row.sum());
    for ((line, standing), settled) in
        built.summary.miners.iter().zip(&built.standings).zip(&settlement.lines)
    {
        let before = earlier
            .and_then(|e| e.lines.iter().find(|l| l.hotkey == line.hotkey))
            .map_or(0, |l| l.idle_epochs);
        let idle = if line.owed == Owed::ZERO { before + 1 } else { 0 };
        assert_eq!(settled.idle_epochs, idle);
        let balance = u128::from(settled.carried.balance_after.units().get());
        let below_step = balance > 0 && balance * row_sum < pool;
        let gone = *standing == Standing::Deregistered || idle >= 30;
        assert_eq!(settled.written_off.is_some(), below_step && gone, "line {line:?}");
        if let Some(off) = settled.written_off {
            assert_eq!(off.amount, settled.carried.balance_after);
            assert_eq!(settled.carried_forward(), Owed::ZERO);
        }
    }
}

fn miner_of(n: u8) -> u16 {
    1 + u16::from(n) % MINERS
}

/// The inputs for everybody who has a balance or earned something, the total of their claims,
/// and whether every claim fits 64 bits.
fn inputs(books: &Books, shape: &EpochShape, hint: u64) -> (Vec<MinerInput>, u128, bool) {
    let mut earned: BTreeMap<u16, u64> = BTreeMap::new();
    let mut last = hint;
    for (n, amount) in shape.earnings.iter().take(16) {
        last = amount.resolve(last, hint);
        let sum = earned.entry(miner_of(*n)).or_default();
        *sum = sum.saturating_add(last);
    }
    let mut numbers: Vec<u16> = books.balances.keys().chain(earned.keys()).copied().collect();
    numbers.sort_unstable();
    numbers.dedup();
    let mut miners = Vec::new();
    let (mut fits, mut total) = (true, 0u128);
    for n in numbers {
        let (balance, earned) =
            (books.balances.get(&n).copied().unwrap_or(0), earned.get(&n).copied().unwrap_or(0));
        if balance == 0 && earned == 0 {
            continue;
        }
        fits &= balance.checked_add(earned).is_some();
        total += u128::from(balance) + u128::from(earned);
        miners.push(MinerInput {
            hotkey: hotkey(n),
            last_uid: uid(books.last_uid.get(&n).copied().unwrap_or(n)),
            balance_before: owed(balance),
            models: if earned == 0 { vec![] } else { vec![model_line(earned)] },
        });
    }
    (miners, total, fits)
}

fn metagraph(books: &Books) -> Metagraph {
    let mut payees: Vec<Payee> = books
        .holders
        .iter()
        .map(|(n, u)| Payee { hotkey: hotkey(*n), uid: uid(*u), owner_coldkey: false })
        .collect();
    payees.push(Payee { hotkey: hotkey(0), uid: uid(BURN_UID), owner_coldkey: true });
    Metagraph::new(payees).expect("holders are one to one")
}

fn toggle(books: &mut Books, n: u16, round: u64) {
    if books.holders.remove(&n).is_none() {
        // Back under a UID nobody else can hold: 1000 + round x 64 + n is unique per round.
        let fresh = 1_000 + (round as u16 % 900) * 64 + n;
        books.holders.insert(n, fresh);
    }
}

fn run_epoch(
    books: &mut Books,
    mode: ConsensusMode,
    round: u64,
    shape: &EpochShape,
    hint: u64,
) -> bool {
    if let Some(n) = shape.toggle {
        toggle(books, miner_of(n), round);
    }
    let graph = metagraph(books);
    let rates = rate_cards();
    let (miners, total, fits) = inputs(books, shape, hint);
    let (alpha_rao, units_per_alpha) = shape.pool.resolve(total, hint);
    let pool = Pool::new(PoolInputs { alpha_rao, units_per_alpha });
    let ctx = Context {
        epoch: epoch(round),
        pay_epoch: epoch(round + 1),
        // Round r covers ledger rows (10 r, 10 r + 10]: each starts where the last ended.
        watermarks: Watermarks::new(round * 10, round * 10 + 10).unwrap(),
        top_ups: &books.top_ups,
        mode,
        previous: [round as u8; 32],
        pool,
        burn_uid: uid(BURN_UID),
        metagraph: &graph,
        rates: &rates,
    };
    if Pool::try_new(PoolInputs { alpha_rao, units_per_alpha }).is_err() {
        // A pool that saturated cannot be read back from its inputs: never published.
        let got = build_summary(&ctx, miners);
        assert!(matches!(got, Err(SummaryError::Pool | SummaryError::Claim { .. })), "{got:?}");
        return false;
    }
    if !fits {
        // A claim above u64::MAX units: refused, and named as the claim, never capped.
        assert!(matches!(build_summary(&ctx, miners), Err(SummaryError::Claim { .. })));
        return false;
    }
    let built = match build_summary(&ctx, miners) {
        Ok(built) => built,
        Err(why) => panic!("build refused a valid ledger: {why}"),
    };
    let audited = audit(&built.summary, &ctx).expect("a built summary passes its audit");
    assert_eq!((&audited.row, &audited.standings), (&built.row, &built.standings));
    if let Some(last) = &books.last {
        let link = LinkInputs { settlement: last, next: &built.summary };
        assert_eq!(audit_link(&link), Ok(()), "the next summary starts from the last balances");
        tampered_links_are_refused(&link, round);
    }
    let predicted = realised(&built.row, alpha_rao);
    let honest = matches!(shape.chain, ChainShape::Honest);
    let mut per_miner: Vec<(Hotkey, u64)> = Vec::new();
    let mut noise = shapes_noise(&shape.chain);
    for (line, standing) in built.summary.miners.iter().zip(&built.standings) {
        let fair = if *standing == Standing::Payable { predicted.paid_to(line.uid) } else { 0 };
        let rao = match &shape.chain {
            ChainShape::Honest => fair,
            ChainShape::Jitter(_) => (fair.saturating_add(noise() % 15)).saturating_sub(7),
            ChainShape::Nothing => 0,
            ChainShape::Scaled(k) => {
                (u128::from(fair) * u128::from(*k) / 16).min(u128::from(u64::MAX)) as u64
            }
            ChainShape::Anything(_) => continue,
        };
        per_miner.push((line.hotkey, rao));
    }
    if let ChainShape::Anything(list) = &shape.chain {
        let mut seen = BTreeMap::new();
        for (n, rao) in list.iter().take(64) {
            seen.entry(u16::from(*n) % (MINERS + 8)).or_insert(*rao);
        }
        per_miner = seen.into_iter().map(|(n, rao)| (hotkey(n), rao)).collect();
    }
    let per_miner: Vec<(Hotkey, AlphaRao)> =
        per_miner.into_iter().map(|(h, rao)| (h, AlphaRao::new(rao))).collect();
    // Read at the end of the pay epoch (C4); the claim epoch's own label is refused.
    let wrong = Credited::new(epoch(round), per_miner.clone(), AlphaRao::ZERO).unwrap();
    assert_eq!(
        settle_epoch(&built.summary, &built.standings, &wrong, books.last.as_ref()),
        Err(sn46_payout::summary::SettleError::Epoch)
    );
    let credited = Credited::new(epoch(round + 1), per_miner, AlphaRao::ZERO).unwrap();
    let earlier = books.last.as_ref();
    let settlement =
        settle_epoch(&built.summary, &built.standings, &credited, earlier).expect("settles");
    check_write_offs(&built, &settlement, earlier, pool_value(&pool));
    let pool_units = pool_value(&pool);
    let payable_total: u128 = built
        .summary
        .miners
        .iter()
        .zip(&built.standings)
        .filter(|(_, s)| **s == Standing::Payable)
        .map(|(line, _)| u128::from(line.claim.units().get()))
        .sum();
    // P5: the excess is every line's excess plus the stray alpha valued at the price, and the
    // alarm is raised exactly when it is above 1% of the payable claims.
    assert_eq!(settlement.claimed, payable_total);
    let stray =
        u128::from(sn46_payout::chain::value(settlement.stray_alpha_rao, units_per_alpha).get());
    let excess: u128 =
        settlement.lines.iter().map(|l| u128::from(l.carried.excess.get())).sum::<u128>() + stray;
    assert_eq!(settlement.excess, excess);
    let above = excess > 0 && excess * 1_000 > payable_total * 10;
    assert_eq!(settlement.excess_alarm().is_some(), above);
    // One weight step in units, rounded up, plus what valuing rao in units can lose.
    let step =
        pool_units / u128::from(built.row.sum()) + u128::from(units_per_alpha / 1_000_000_000) + 3;
    for ((line, standing), settled) in
        built.summary.miners.iter().zip(&built.standings).zip(&settlement.lines)
    {
        let n = number(&line.hotkey);
        let carried = settled.carried;
        carried.debug_check();
        assert_eq!(carried.claim, line.claim);
        assert!(carried.balance_after <= line.claim, "a balance only grows by what was earned");
        // What the pool was too short for, worked out with big integers: the claim less its
        // pro-rata share, or all of it for a miner the row may not pay.
        let claim = line.claim.units().get();
        let beyond = if *standing != Standing::Payable {
            claim
        } else if payable_total <= pool_units {
            0
        } else {
            let share = reference::mul_div_floor(claim, pool_units, payable_total).unwrap();
            claim - u64::try_from(share).unwrap()
        };
        assert_eq!(carried.short.units().get(), beyond.min(carried.balance_after.units().get()));
        if honest {
            assert_eq!(carried.excess, Units::ZERO, "our own row paid past a claim");
            if *standing != Standing::Payable {
                assert_eq!(carried.applied, Owed::ZERO);
                assert_eq!(line.weight, 0);
            } else if payable_total <= pool_units {
                let left = u128::from(carried.balance_after.units().get());
                assert!(left <= step, "miner {n}: {left} stranded, one step is {step}");
            }
        }
        books.earned += u128::from(line.owed.units().get());
        books.applied += u128::from(carried.applied.units().get());
        books.balances.insert(n, settled.carried_forward().units().get());
        books.written_off +=
            settled.written_off.map_or(0, |off| u128::from(off.amount.units().get()));
        books.last_uid.insert(n, line.uid.get());
    }
    if honest {
        let paid: u128 = settlement.lines.iter().map(|l| u128::from(l.credited.get())).sum();
        assert!(paid <= pool_units, "the row paid out more than the pool is worth");
    }
    books.balances.retain(|_, balance| *balance > 0);
    books.last = Some(settlement);
    books.top_ups.clear();
    for (n, cash) in shape.top_ups.iter().take(8) {
        let n = miner_of(*n);
        let Some(balance) = books.balances.get_mut(&n) else { continue };
        if books.top_ups.iter().any(|t| t.hotkey == hotkey(n)) {
            continue;
        }
        let paid = top_up(owed(*balance), Units::new(cash.resolve(*balance, hint)));
        *balance = paid.balance_after.units().get();
        books.topped_up += u128::from(paid.paid.units().get());
        if paid.paid != Owed::ZERO {
            books.top_ups.push(TopUp { hotkey: hotkey(n), amount: paid.paid });
        }
    }
    books.balances.retain(|_, balance| *balance > 0);
    let outstanding: u128 = books.balances.values().map(|b| u128::from(*b)).sum();
    let accounted = books.applied + books.topped_up + books.written_off + outstanding;
    assert_eq!(books.earned, accounted, "conservation");
    true
}

/// One line's opening balance off by one unit, and one line dropped: the link must notice the
/// first always and the second whenever the dropped line carried a balance.
fn tampered_links_are_refused(link: &LinkInputs<'_>, round: u64) {
    let lines = link.next.miners.len();
    if lines == 0 {
        return;
    }
    let at = (round as usize * 7) % lines;
    let mut nudged = link.next.clone();
    let balance = nudged.miners[at].balance_before.units().get();
    nudged.miners[at].balance_before = owed(balance.wrapping_add(1));
    assert_eq!(
        audit_link(&LinkInputs { next: &nudged, ..*link }),
        Err(LinkError::Balance { line: at })
    );
    // Rows paid twice or never: watermarks that overlap the last epoch's or leave a gap.
    let mut shifted = link.next.clone();
    let (from, to) = (shifted.watermarks.from_seq(), shifted.watermarks.to_seq());
    for from in [from.wrapping_sub(1), from.wrapping_add(1)] {
        shifted.watermarks = Watermarks::new(from, to.max(from)).unwrap();
        assert_eq!(audit_link(&LinkInputs { next: &shifted, ..*link }), Err(LinkError::Watermarks));
    }
    let mut dropped = link.next.clone();
    let gone = dropped.miners.remove(at);
    let refused = audit_link(&LinkInputs { next: &dropped, ..*link });
    if gone.balance_before == Owed::ZERO {
        assert_eq!(refused, Ok(()));
    } else {
        assert_eq!(refused, Err(LinkError::BalanceDropped));
    }
}

/// A small generator for the jitter.
fn shapes_noise(chain: &ChainShape) -> impl FnMut() -> u64 {
    let mut state = match chain {
        ChainShape::Jitter(seed) => *seed,
        _ => 0,
    };
    move || {
        state =
            state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        state >> 33
    }
}

fuzz_target!(|input: Input| {
    let mut books = Books::default();
    for n in 1..=1 + u16::from(input.registered) % MINERS {
        books.holders.insert(n, n);
    }
    let mut mode = if input.yuma { ConsensusMode::Yuma } else { ConsensusMode::Null };
    for (round, shape) in input.epochs.iter().take(EPOCHS_MAX).enumerate() {
        if shape.switch_mode {
            mode =
                if mode == ConsensusMode::Yuma { ConsensusMode::Null } else { ConsensusMode::Yuma };
        }
        if !run_epoch(&mut books, mode, round as u64 + 1, shape, input.hint) {
            return;
        }
    }
});
