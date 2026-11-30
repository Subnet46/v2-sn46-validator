//! Build a summary from any ledger and metagraph, audit it, then change one field:
//! - building succeeds, the audit accepts it and recomputes the same row;
//! - the row equals the big-integer reference's row for the lines worked out to be payable by a
//!   separate, simpler rule;
//! - a summary with any ONE field changed is refused, or the change is one of the few a single
//!   summary cannot expose, and then it is shown to be harmless: every amount and weight is the
//!   same and the audit recomputes the same row. Those are: token and request counts and the rate
//!   version within the bound `owed <= rate x tokens`; a model line owed nothing removed; the stale
//!   UID of a hotkey that holds none; the hotkey of a line with weight zero, which `audit_link`
//!   catches whenever that line carried a balance; and a whole line deleted, which is caught by
//!   comparing the recomputed row with the chain's whenever the line had a weight and by
//!   `audit_link` whenever it carried a balance.
#![no_main]
use std::collections::BTreeMap;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use sn46_payout::carry::Carried;
use sn46_payout::summary::{
    Audited, Context, LinkInputs, Metagraph, MinerInput, Payee, SettledLine, Settlement, Standing,
    SummaryError, audit, audit_link, build_summary,
};
use sn46_types::epoch::{ConsensusMode, EpochSummary, ModelLine, Pool, PoolInputs, Watermarks};
use sn46_types::ids::{Model, RateVersion, Uid};
use sn46_types::units::{Owed, TokenCounts, Tokens, Units};

#[path = "../reference.rs"]
mod reference;
#[path = "../shapes.rs"]
mod shapes;
#[path = "../world.rs"]
mod world;
use world::{epoch, hotkey, number, owed, rate_cards, uid};

#[derive(Arbitrary, Debug)]
struct ModelShape {
    second_card: bool,
    requests: u16,
    prompt: u32,
    cached: u32,
    completion: u32,
    /// Owed, in 255ths of what the rate allows.
    share: u8,
}

#[derive(Arbitrary, Debug)]
struct MinerShape {
    hotkey: u8,
    last_uid: u8,
    balance: shapes::Amount,
    models: Vec<ModelShape>,
}

#[derive(Arbitrary, Debug, Clone, Copy)]
enum LineChange {
    Hotkey(u8),
    Uid(u16),
    Balance(u64),
    BalanceNudge(i8),
    Owed(u64),
    OwedNudge(i8),
    Claim(u64),
    ClaimNudge(i8),
    Weight(u16),
    WeightNudge(i8),
}

#[derive(Arbitrary, Debug, Clone, Copy)]
enum ModelChange {
    Rate(u8),
    Requests(u64),
    Prompt(u64),
    PromptNudge(i8),
    Cached(u64),
    Completion(u64),
    CompletionNudge(i8),
    Owed(u64),
    OwedNudge(i8),
    Remove,
    Duplicate,
    SwapWithNext,
}

#[derive(Arbitrary, Debug, Clone, Copy)]
enum Mutation {
    Epoch(u8),
    Mode,
    Previous(u8, u8),
    PoolAlpha(u64),
    PoolPrice(u64),
    BurnWeight(u16),
    BurnWeightNudge(i8),
    RemoveLine(u8),
    DuplicateLine(u8),
    SwapLines(u8),
    Line(u8, LineChange),
    Model(u8, u8, ModelChange),
}

#[derive(Arbitrary, Debug)]
struct Input {
    yuma: bool,
    hint: u64,
    burn_uid: u8,
    pool: shapes::PoolShape,
    /// (hotkey, uid, owner coldkey)
    registered: Vec<(u8, u8, bool)>,
    miners: Vec<MinerShape>,
    mutation: Mutation,
}

const LINES_MAX: usize = 48;

fn model_lines(shapes: &[ModelShape]) -> Vec<ModelLine> {
    let cards = rate_cards();
    let mut lines: BTreeMap<u32, ModelLine> = BTreeMap::new();
    for shape in shapes.iter().take(4) {
        let card = &cards[usize::from(shape.second_card)];
        let counts = TokenCounts {
            prompt: shape.prompt.into(),
            cached: shape.cached.min(shape.prompt).into(),
            completion: shape.completion.into(),
            reasoning: 0,
        };
        let priced = card.payout().priced(Tokens::new(counts).unwrap()).units().get();
        let amount = (u128::from(priced) * u128::from(shape.share) / 255) as u64;
        lines.entry(card.version().get()).or_insert(ModelLine {
            model: Model::DeepSeekV41Flash,
            rate: card.version(),
            requests: u64::from(shape.requests).max(1),
            tokens: Tokens::new(counts).unwrap(),
            owed: owed(amount),
        });
    }
    lines.into_values().collect()
}

/// A ledger with one row per hotkey and no rows about nothing, and whether every claim fits.
fn ledger(input: &Input) -> (Vec<MinerInput>, bool) {
    let mut miners: BTreeMap<u8, MinerInput> = BTreeMap::new();
    let (mut last, mut fits) = (input.hint, true);
    for shape in input.miners.iter().take(LINES_MAX) {
        last = shape.balance.resolve(last, input.hint);
        let models = model_lines(&shape.models);
        if models.is_empty() && last == 0 {
            continue;
        }
        let earned: u64 = models.iter().map(|m| m.owed.units().get()).sum();
        let hotkey_no = shape.hotkey % 40;
        if miners.contains_key(&hotkey_no) {
            continue;
        }
        fits &= last.checked_add(earned).is_some();
        miners.insert(
            hotkey_no,
            MinerInput {
                hotkey: hotkey(hotkey_no.into()),
                last_uid: uid(u16::from(shape.last_uid % 48)),
                balance_before: owed(last),
                models,
            },
        );
    }
    (miners.into_values().collect(), fits)
}

fn metagraph(input: &Input) -> (Metagraph, BTreeMap<u16, (u16, bool)>) {
    let mut by_hotkey: BTreeMap<u16, (u16, bool)> = BTreeMap::new();
    let mut taken: BTreeMap<u16, u16> = BTreeMap::new();
    for (h, u, owner) in input.registered.iter().take(64) {
        let (h, u) = (u16::from(*h % 40), u16::from(*u % 48));
        if by_hotkey.contains_key(&h) || taken.contains_key(&u) {
            continue;
        }
        by_hotkey.insert(h, (u, *owner));
        taken.insert(u, h);
    }
    // Mostly, an owner hotkey (47: no miner or mutation uses it) holds the burn UID, as on chain;
    // with the top bit of `burn_uid` set, whatever `registered` says, so a burn UID that is not
    // the owner's is refused (overnight review V1).
    let burn = u16::from(input.burn_uid % 48);
    if input.burn_uid < 128 && !taken.contains_key(&burn) {
        by_hotkey.insert(47, (burn, true));
    }
    let payees = by_hotkey
        .iter()
        .map(|(h, (u, owner))| Payee { hotkey: hotkey(*h), uid: uid(*u), owner_coldkey: *owner })
        .collect();
    (Metagraph::new(payees).expect("one to one"), by_hotkey)
}

/// What kind of change was made, for deciding whether an accepted mutant is acceptable.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Kind {
    /// Must always be refused.
    Money,
    /// Counts and rate version of a model line, or a model line owed nothing removed.
    Stats,
    /// The UID of line `usize`.
    Uid(usize),
    /// The hotkey of line `usize`.
    Hotkey(usize),
    /// Line `usize` removed.
    Removed(usize),
}

fn nudge(value: u64, by: i8) -> u64 {
    value.wrapping_add_signed(i64::from(by))
}

fn change_line(summary: &mut EpochSummary, at: usize, change: LineChange) -> Kind {
    let line = &mut summary.miners[at];
    match change {
        LineChange::Hotkey(n) => {
            line.hotkey = hotkey(u16::from(n % 44));
            return Kind::Hotkey(at);
        }
        LineChange::Uid(u) => {
            line.uid = uid(u % 64);
            return Kind::Uid(at);
        }
        LineChange::Balance(n) => line.balance_before = owed(n),
        LineChange::BalanceNudge(by) => {
            line.balance_before = owed(nudge(line.balance_before.units().get(), by))
        }
        LineChange::Owed(n) => line.owed = owed(n),
        LineChange::OwedNudge(by) => line.owed = owed(nudge(line.owed.units().get(), by)),
        LineChange::Claim(n) => line.claim = owed(n),
        LineChange::ClaimNudge(by) => line.claim = owed(nudge(line.claim.units().get(), by)),
        LineChange::Weight(w) => line.weight = w,
        LineChange::WeightNudge(by) => line.weight = line.weight.wrapping_add_signed(by.into()),
    }
    Kind::Money
}

fn change_model(models: &mut Vec<ModelLine>, at: usize, change: ModelChange) -> Kind {
    match change {
        ModelChange::Rate(v) => models[at].rate = RateVersion::new(u32::from(v % 4)),
        ModelChange::Requests(n) => models[at].requests = n,
        // Impossible counts cannot be written into a model line (T10): such a change is a no-op.
        ModelChange::Prompt(n) => retoken(&mut models[at], |c| c.prompt = n),
        ModelChange::PromptNudge(by) => {
            retoken(&mut models[at], |c| c.prompt = nudge(c.prompt, by))
        }
        ModelChange::Cached(n) => retoken(&mut models[at], |c| c.cached = n),
        ModelChange::Completion(n) => retoken(&mut models[at], |c| c.completion = n),
        ModelChange::CompletionNudge(by) => {
            retoken(&mut models[at], |c| c.completion = nudge(c.completion, by))
        }
        ModelChange::Owed(n) => {
            models[at].owed = owed(n);
            return Kind::Money;
        }
        ModelChange::OwedNudge(by) => {
            models[at].owed = owed(nudge(models[at].owed.units().get(), by));
            return Kind::Money;
        }
        ModelChange::Remove => {
            let gone = models.remove(at);
            return if gone.owed == Owed::ZERO { Kind::Stats } else { Kind::Money };
        }
        ModelChange::Duplicate => {
            let again = models[at];
            models.insert(at, again);
            return Kind::Money;
        }
        ModelChange::SwapWithNext => {
            if at + 1 < models.len() {
                models.swap(at, at + 1);
            }
            return Kind::Money;
        }
    }
    Kind::Stats
}

fn mutate(summary: &mut EpochSummary, mutation: Mutation) -> Option<Kind> {
    let lines = summary.miners.len();
    let line_at = |n: u8| (lines > 0).then(|| usize::from(n) % lines);
    match mutation {
        Mutation::Epoch(n) => summary.claim_epoch = epoch(2 + u64::from(n)),
        Mutation::Mode => {
            summary.mode = match summary.mode {
                ConsensusMode::Yuma => ConsensusMode::Null,
                ConsensusMode::Null => ConsensusMode::Yuma,
            }
        }
        Mutation::Previous(at, bits) => summary.previous[usize::from(at % 32)] ^= bits,
        Mutation::PoolAlpha(alpha_rao) => {
            let units_per_alpha = summary.pool.units_per_alpha();
            summary.pool = Pool::new(PoolInputs { alpha_rao, units_per_alpha });
        }
        Mutation::PoolPrice(units_per_alpha) => {
            let alpha_rao = summary.pool.alpha_rao();
            summary.pool = Pool::new(PoolInputs { alpha_rao, units_per_alpha });
        }
        Mutation::BurnWeight(w) => summary.burn_weight = w,
        Mutation::BurnWeightNudge(by) => {
            summary.burn_weight = summary.burn_weight.wrapping_add_signed(by.into());
        }
        Mutation::RemoveLine(n) => {
            let at = line_at(n)?;
            summary.miners.remove(at);
            return Some(Kind::Removed(at));
        }
        Mutation::DuplicateLine(n) => {
            let at = line_at(n)?;
            let again = summary.miners[at].clone();
            summary.miners.insert(at, again);
        }
        Mutation::SwapLines(n) => {
            let at = line_at(n)?;
            if at + 1 < lines {
                summary.miners.swap(at, at + 1);
            }
        }
        Mutation::Line(n, change) => return Some(change_line(summary, line_at(n)?, change)),
        Mutation::Model(n, m, change) => {
            let models = &mut summary.miners[line_at(n)?].models;
            if models.is_empty() {
                return None;
            }
            let at = usize::from(m) % models.len();
            return Some(change_model(models, at, change));
        }
    }
    Some(Kind::Money)
}

/// The amounts and weights of a summary: what money moves on.
fn money(summary: &EpochSummary) -> Vec<(Owed, Owed, Owed, u16)> {
    summary.miners.iter().map(|l| (l.balance_before, l.owed, l.claim, l.weight)).collect()
}

/// An earlier epoch that left every line of `summary` exactly its `balance_before`.
fn earlier(summary: &EpochSummary) -> Settlement {
    let lines = summary
        .miners
        .iter()
        .map(|line| SettledLine {
            hotkey: line.hotkey,
            credited: Units::ZERO,
            carried: Carried {
                claim: line.balance_before,
                applied: Owed::ZERO,
                excess: Units::ZERO,
                balance_after: line.balance_before,
                short: Owed::ZERO,
                dust: line.balance_before,
            },
            idle_epochs: 0,
            written_off: None,
        })
        .collect();
    let watermarks = Watermarks::new(0, summary.watermarks.from_seq()).expect("ascending");
    Settlement { epoch: epoch(0), watermarks, lines, stray_alpha_rao: 0, claimed: 0, excess: 0 }
}

/// An accepted mutant must be one of the harmless kinds, and harmless.
fn accepted(
    kind: Kind,
    original: &EpochSummary,
    mutant: &EpochSummary,
    rows: (&Audited, &Audited),
) {
    let settlement = earlier(original);
    let link = audit_link(&LinkInputs { settlement: &settlement, next: mutant });
    if let Kind::Removed(at) = kind {
        // The one change that can leave a summary consistent in itself with another row: a paid
        // line deleted (under Yuma the burn weight is 65,535 with or without it). The row the
        // audit recomputes then differs from the one on chain, which is how it is caught.
        let mut rest = money(original);
        let gone = rest.remove(at);
        assert_eq!(rest, money(mutant));
        assert_eq!(original.burn_weight, mutant.burn_weight);
        assert_eq!(gone.3 > 0, rows.0.row.stored() != rows.1.row.stored(), "caught by the chain");
        assert_eq!(link.is_err(), gone.0 != Owed::ZERO, "caught by the link");
        return;
    }
    assert_eq!(rows.0.row, rows.1.row, "{kind:?}: accepted with a different row");
    assert_eq!(money(original), money(mutant));
    assert_eq!(original.burn_weight, mutant.burn_weight);
    match kind {
        Kind::Money => panic!("a change to money was accepted"),
        Kind::Removed(_) => {}
        Kind::Stats => assert_eq!(link, Ok(())),
        Kind::Uid(at) => {
            assert_eq!(rows.0.standings[at], Standing::Deregistered, "a held UID was changed");
            assert_eq!(link, Ok(()));
        }
        Kind::Hotkey(at) => {
            assert_eq!(original.miners[at].weight, 0, "a paid line changed hands");
            assert_eq!(link.is_err(), original.miners[at].balance_before != Owed::ZERO);
        }
    }
}

fuzz_target!(|input: Input| {
    let (graph, by_hotkey) = metagraph(&input);
    let (miners, fits) = ledger(&input);
    let total: u128 = miners
        .iter()
        .map(|m| {
            u128::from(m.balance_before.units().get())
                + m.models.iter().map(|l| u128::from(l.owed.units().get())).sum::<u128>()
        })
        .sum();
    let (alpha_rao, units_per_alpha) = input.pool.resolve(total, input.hint);
    let burn_uid = u16::from(input.burn_uid % 48);
    let rates = rate_cards();
    let ctx = Context {
        pay_epoch: epoch(2),
        watermarks: Watermarks::new(0, 0).unwrap(),
        top_ups: &[],
        epoch: epoch(1),
        mode: if input.yuma { ConsensusMode::Yuma } else { ConsensusMode::Null },
        previous: [7; 32],
        pool: Pool::new(PoolInputs { alpha_rao, units_per_alpha }),
        burn_uid: uid(burn_uid),
        metagraph: &graph,
        rates: &rates,
    };
    if !graph.owner_holds(uid(burn_uid)) {
        // Before anything else in the header that can fail here: the burn UID pays whoever
        // holds it, so a summary for one not held by the owner is never built.
        assert_eq!(build_summary(&ctx, miners), Err(SummaryError::BurnUidNotOwner));
        return;
    }
    if Pool::try_new(PoolInputs { alpha_rao, units_per_alpha }).is_err() {
        // A pool that saturated cannot be read back from its inputs: never published.
        let got = build_summary(&ctx, miners);
        assert!(matches!(got, Err(SummaryError::Pool | SummaryError::Claim { .. })), "{got:?}");
        return;
    }
    if !fits {
        assert!(matches!(build_summary(&ctx, miners), Err(SummaryError::Claim { .. })));
        return;
    }
    let built = build_summary(&ctx, miners.clone()).expect("a valid ledger builds");
    let audited = audit(&built.summary, &ctx).expect("a built summary passes its audit");
    assert_eq!((&audited.row, &audited.standings), (&built.row, &built.standings));

    // P8: what is built reads back as itself; it goes out from any submitter it does not pay and
    // whose UID is not the burn's, and is refused from one it pays.
    use sn46_payout::submit::{SubmitContext, SubmitRefusal, check_before_submit, read_back};
    assert_eq!(read_back(&built.row, &built.row.stored()), Ok(()));
    let mode = built.row.mode();
    let outsider = (0..=u16::MAX)
        .map(Uid::new)
        .find(|u| *u != built.row.burn().0 && built.row.weight_of(*u) == 0)
        .expect("a row names at most 4,097 UIDs");
    let from = |submitter| SubmitContext { submitter, mode, metagraph: &graph };
    assert_eq!(check_before_submit(&built.row, &from(outsider)), Ok(()));
    if let Some((paid, _)) = built.row.entries().first() {
        let refused = check_before_submit(&built.row, &from(*paid));
        assert_eq!(refused, Err(SubmitRefusal::PaysSubmitter));
    }

    // The row against the reference, with who is payable decided by a simpler rule: the hotkey
    // holds a UID, is not the owner's, and the UID is not the burn's.
    let mut claims = Vec::new();
    for line in &built.summary.miners {
        let n = number(&line.hotkey);
        let holder = by_hotkey.get(&n).copied();
        let payable = holder.is_some_and(|(u, owner)| !owner && u != burn_uid);
        assert_eq!(line.uid.get(), holder.map_or(line.uid.get(), |(u, _)| u));
        if payable {
            claims.push((line.uid.get(), line.claim.units().get()));
            assert_eq!(line.weight, built.row.weight_of(line.uid));
        } else {
            assert_eq!(line.weight, 0);
        }
    }
    let case = reference::Case { yuma: input.yuma, alpha_rao, units_per_alpha, burn_uid, claims };
    let got = reference::Row {
        entries: built.row.entries().iter().map(|(u, w)| (u.get(), *w)).collect(),
        burn: built.row.burn().1,
    };
    if let Err(why) = reference::check(&case, &got) {
        panic!("{why}");
    }
    assert_eq!(built.summary.burn_weight, got.burn);

    // One change.
    let mut mutant = built.summary.clone();
    let Some(kind) = mutate(&mut mutant, input.mutation) else { return };
    if mutant == built.summary {
        return;
    }
    if let Ok(after) = audit(&mutant, &ctx) {
        accepted(kind, &built.summary, &mutant, (&audited, &after));
    }
});

fn retoken(line: &mut ModelLine, change: impl FnOnce(&mut TokenCounts)) {
    let mut counts = TokenCounts::from(line.tokens);
    change(&mut counts);
    if let Ok(tokens) = Tokens::new(counts) {
        line.tokens = tokens;
    }
}
