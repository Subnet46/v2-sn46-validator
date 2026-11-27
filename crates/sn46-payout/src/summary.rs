//! The published summary of an epoch: building one, auditing one, settling it against what the
//! chain credited, and checking that the next one starts from the balances this one left.
//!
//! `audit` trusts nothing in the summary. It recomputes every sum, the standing of every line
//! from the metagraph, and the row, and compares. What it cannot check is said in
//! `corner-cases-payout.md`: that the requests happened, and the token counts within the bound
//! `owed <= payout rate x tokens`.
//!
//! A summary has one accepted spelling: lines ascend by (UID, hotkey), model lines by (model,
//! rate version), there are no lines about nothing. So two honest builders produce the same
//! bytes and the hash chain over summaries means something.

use sn46_types::epoch::{ConsensusMode, Credited, EpochSummary, MinerLine, ModelLine, Pool};
use sn46_types::ids::{EpochId, Hotkey, Uid};
use sn46_types::units::{Owed, RateCard, TokenCounts, Tokens, Units};

use crate::carry::{Carried, CarryError, CarryInputs, PoolSplit, carry, entitlement};
use crate::chain::value;
use crate::row::{Claim, PayRow, RowInputs, pool_is_consistent, pool_value, row_from_claims};
use crate::{LINES_MAX, MODEL_LINES_MAX, PAYEES_MAX};

/// One registered hotkey as the chain has it when the row is built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Payee {
    pub hotkey: Hotkey,
    pub uid: Uid,
    /// The hotkey belongs to the subnet owner's coldkey: the chain burns what it earns.
    pub owner_coldkey: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MetagraphError {
    #[error("more hotkeys than a subnet has UIDs")]
    TooMany,
    #[error("a UID is held by two hotkeys")]
    DuplicateUid,
    #[error("a hotkey holds two UIDs")]
    DuplicateHotkey,
}

/// Who holds which UID. On chain one UID has one hotkey and one hotkey one UID; a snapshot that
/// says otherwise is not a snapshot of the chain and is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metagraph {
    /// Sorted by hotkey.
    payees: Vec<Payee>,
}

impl Metagraph {
    pub fn new(mut payees: Vec<Payee>) -> Result<Self, MetagraphError> {
        if payees.len() > PAYEES_MAX {
            return Err(MetagraphError::TooMany);
        }
        payees.sort_unstable_by_key(|payee| payee.uid);
        if !payees.is_sorted_by(|a, b| a.uid < b.uid) {
            return Err(MetagraphError::DuplicateUid);
        }
        payees.sort_unstable_by_key(|payee| payee.hotkey);
        if !payees.is_sorted_by(|a, b| a.hotkey < b.hotkey) {
            return Err(MetagraphError::DuplicateHotkey);
        }
        let metagraph = Self { payees };
        metagraph.debug_check();
        Ok(metagraph)
    }
    pub fn debug_check(&self) {
        debug_assert!(self.payees.len() <= PAYEES_MAX);
        debug_assert!(self.payees.is_sorted_by(|a, b| a.hotkey < b.hotkey), "one UID per hotkey");
    }
    pub fn find(&self, hotkey: &Hotkey) -> Option<Payee> {
        let found = self.payees.binary_search_by_key(hotkey, |payee| payee.hotkey);
        found.ok().and_then(|at| self.payees.get(at)).copied()
    }
}

/// Whether the row may pay a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    Payable,
    /// The hotkey holds no UID now. A row naming a UID nobody holds fails as a whole, and one
    /// naming a UID somebody else holds pays the wrong miner.
    Deregistered,
    /// The chain burns what this hotkey earns.
    OwnerColdkey,
    /// The line's UID is where the burn goes.
    BurnUid,
}

/// Everything about an epoch that does not come from our own ledger. An auditor reads these from
/// the chain and from the published rate cards.
#[derive(Debug, Clone, Copy)]
pub struct Context<'a> {
    pub epoch: EpochId,
    pub mode: ConsensusMode,
    /// Digest of the previous summary's signed bytes; all zero for the first.
    pub previous: [u8; 32],
    pub pool: Pool,
    pub burn_uid: Uid,
    pub metagraph: &'a Metagraph,
    /// Every rate card a model line may cite.
    pub rates: &'a [RateCard],
}

/// One miner's epoch as our ledger has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MinerInput {
    pub hotkey: Hotkey,
    /// The UID the hotkey held when it last served. Used only if the hotkey holds none now.
    pub last_uid: Uid,
    pub balance_before: Owed,
    /// In any order.
    pub models: Vec<ModelLine>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltEpoch {
    pub summary: EpochSummary,
    pub row: PayRow,
    /// One per line of the summary, same order.
    pub standings: Vec<Standing>,
}

/// Why a summary is refused. `line` counts lines of the summary from zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SummaryError {
    #[error("not the epoch being audited")]
    Epoch,
    #[error("not the consensus mode the chain is in")]
    Mode,
    #[error("does not chain to the previous summary")]
    Previous,
    #[error("not the pool the chain had")]
    Pool,
    #[error("more lines than a summary can carry")]
    TooManyLines,
    #[error("line {line}: lines must ascend by UID, then hotkey")]
    LineOrder { line: usize },
    #[error("a hotkey has two lines")]
    DuplicateHotkey,
    #[error("line {line}: nothing carried and nothing served")]
    EmptyLine { line: usize },
    #[error("line {line}: too many model lines")]
    TooManyModelLines { line: usize },
    #[error("line {line}: model lines must ascend by model, then rate version")]
    ModelOrder { line: usize },
    #[error("line {line}: a model line without requests")]
    NoRequests { line: usize },
    #[error("line {line}: impossible token counts")]
    ImpossibleTokens { line: usize },
    #[error("line {line}: no such rate card")]
    UnknownRate { line: usize },
    #[error("line {line}: owed more than the payout rate times the tokens")]
    OwedAboveRate { line: usize },
    #[error("line {line}: owed is not the sum of its model lines")]
    OwedSum { line: usize },
    #[error("line {line}: claim is not balance plus owed")]
    Claim { line: usize },
    #[error("line {line}: not the UID this hotkey holds")]
    Uid { line: usize },
    #[error("line {line}: not the weight the claims and the pool give")]
    Weight { line: usize },
    #[error("not the burn weight the claims and the pool give")]
    BurnWeight,
}

/// What an audit recomputed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Audited {
    pub row: PayRow,
    pub standings: Vec<Standing>,
}

/// Builds the summary and the row of one epoch. Lines and model lines may come in any order; the
/// result does not depend on it.
pub fn build_summary(
    context: &Context<'_>,
    miners: Vec<MinerInput>,
) -> Result<BuiltEpoch, SummaryError> {
    if miners.len() > LINES_MAX {
        return Err(SummaryError::TooManyLines);
    }
    let mut lines: Vec<MinerLine> = miners.into_iter().map(|m| draft_line(context, m)).collect();
    lines.sort_unstable_by_key(|line| (line.uid, line.hotkey));
    let mut summary = EpochSummary {
        epoch: context.epoch,
        mode: context.mode,
        previous: context.previous,
        pool: context.pool,
        miners: lines,
        burn_weight: 0,
    };
    let Audited { row, standings } = recompute(&summary, context)?;
    for (line, standing) in summary.miners.iter_mut().zip(&standings) {
        line.weight = line_weight(&row, line.uid, *standing);
    }
    summary.burn_weight = row.burn().1;
    // Pair: what was just built passes the audit a stranger would run.
    debug_assert_eq!(
        audit(&summary, context),
        Ok(Audited { row: row.clone(), standings: standings.clone() })
    );
    Ok(BuiltEpoch { summary, row, standings })
}

/// A line with its sums filled in and no weight yet. Sums that do not fit saturate here and are
/// then refused by `recompute`, which adds them up again with checks.
fn draft_line(context: &Context<'_>, miner: MinerInput) -> MinerLine {
    let MinerInput { hotkey, last_uid, balance_before, mut models } = miner;
    models.sort_unstable_by_key(|model| (model.model, model.rate));
    let owed = models.iter().fold(Units::ZERO, |sum, model| {
        sum.checked_add(model.owed.units()).unwrap_or(Units::new(u64::MAX))
    });
    let owed = Owed::new(owed);
    let claim = balance_before.checked_add(owed).unwrap_or(Owed::new(Units::new(u64::MAX)));
    let uid = context.metagraph.find(&hotkey).map_or(last_uid, |payee| payee.uid);
    debug_assert!(claim >= balance_before);
    debug_assert!(claim >= owed);
    MinerLine { hotkey, uid, balance_before, owed, claim, weight: 0, models }
}

/// The weight a line must carry given the row.
fn line_weight(row: &PayRow, uid: Uid, standing: Standing) -> u16 {
    debug_assert!(standing != Standing::Payable || uid != row.burn().0);
    match standing {
        Standing::Payable => row.weight_of(uid),
        Standing::Deregistered | Standing::OwnerColdkey | Standing::BurnUid => 0,
    }
}

/// Recomputes a summary from nothing but its own lines and the context, and refuses it unless
/// every figure in it is the one recomputed.
pub fn audit(summary: &EpochSummary, context: &Context<'_>) -> Result<Audited, SummaryError> {
    let audited = recompute(summary, context)?;
    debug_assert_eq!(audited.standings.len(), summary.miners.len());
    for (index, (line, standing)) in summary.miners.iter().zip(&audited.standings).enumerate() {
        if line.weight != line_weight(&audited.row, line.uid, *standing) {
            return Err(SummaryError::Weight { line: index });
        }
    }
    if summary.burn_weight != audited.row.burn().1 {
        return Err(SummaryError::BurnWeight);
    }
    audited.row.debug_check();
    Ok(audited)
}

/// Everything but the weights: the header, the order, every line's sums and standing, and the
/// row those give.
fn recompute(summary: &EpochSummary, context: &Context<'_>) -> Result<Audited, SummaryError> {
    check_header(summary, context)?;
    check_order(summary)?;
    let mut standings = Vec::with_capacity(summary.miners.len());
    let mut claims = Vec::with_capacity(summary.miners.len());
    for (index, line) in summary.miners.iter().enumerate() {
        let standing = check_line(index, line, context)?;
        if standing == Standing::Payable {
            claims.push(Claim { uid: line.uid, amount: line.claim });
        }
        standings.push(standing);
    }
    let inputs = RowInputs {
        mode: context.mode,
        pool: context.pool,
        burn_uid: context.burn_uid,
        claims: &claims,
    };
    // Cannot fail: payable lines are lines of distinct registered hotkeys, and a metagraph has at
    // most `PAYEES_MAX` of those.
    debug_assert!(claims.len() <= PAYEES_MAX);
    let built = row_from_claims(&inputs).map_err(|_| SummaryError::TooManyLines)?;
    debug_assert!(built.excluded.is_empty(), "payable lines have distinct UIDs, none the burn's");
    debug_assert_eq!(standings.len(), summary.miners.len());
    Ok(Audited { row: built.row, standings })
}

fn check_header(summary: &EpochSummary, context: &Context<'_>) -> Result<(), SummaryError> {
    if summary.epoch != context.epoch {
        return Err(SummaryError::Epoch);
    }
    if summary.mode != context.mode {
        return Err(SummaryError::Mode);
    }
    if summary.previous != context.previous {
        return Err(SummaryError::Previous);
    }
    if summary.pool != context.pool {
        return Err(SummaryError::Pool);
    }
    // A pool read from JSON can carry a value its own inputs do not give.
    if !pool_is_consistent(&summary.pool) {
        return Err(SummaryError::Pool);
    }
    if summary.miners.len() > LINES_MAX {
        return Err(SummaryError::TooManyLines);
    }
    Ok(())
}

fn check_order(summary: &EpochSummary) -> Result<(), SummaryError> {
    let keys = summary.miners.iter().map(|line| (line.uid, line.hotkey));
    let mut previous: Option<(Uid, Hotkey)> = None;
    for (index, key) in keys.enumerate() {
        if previous.is_some_and(|earlier| earlier >= key) {
            return Err(SummaryError::LineOrder { line: index });
        }
        previous = Some(key);
    }
    // A hotkey that lost its UID may share a stale UID with nobody, so the same hotkey twice
    // need not be adjacent above.
    let mut hotkeys: Vec<Hotkey> = summary.miners.iter().map(|line| line.hotkey).collect();
    hotkeys.sort_unstable();
    if !hotkeys.is_sorted_by(|a, b| a < b) {
        return Err(SummaryError::DuplicateHotkey);
    }
    debug_assert_eq!(hotkeys.len(), summary.miners.len());
    Ok(())
}

/// One line: its model lines, its two sums, and whether the row may pay it.
fn check_line(
    index: usize,
    line: &MinerLine,
    context: &Context<'_>,
) -> Result<Standing, SummaryError> {
    if line.models.is_empty() && line.balance_before == Owed::ZERO {
        return Err(SummaryError::EmptyLine { line: index });
    }
    let owed = check_models(index, line, context)?;
    if line.owed != owed {
        return Err(SummaryError::OwedSum { line: index });
    }
    if line.balance_before.checked_add(line.owed) != Some(line.claim) {
        return Err(SummaryError::Claim { line: index });
    }
    debug_assert!(line.claim >= line.owed);
    let Some(payee) = context.metagraph.find(&line.hotkey) else {
        return Ok(Standing::Deregistered);
    };
    if payee.uid != line.uid {
        return Err(SummaryError::Uid { line: index });
    }
    if line.uid == context.burn_uid {
        return Ok(Standing::BurnUid);
    }
    if payee.owner_coldkey {
        return Ok(Standing::OwnerColdkey);
    }
    Ok(Standing::Payable)
}

/// The model lines of one miner: ordered, each within its rate card. Returns their sum.
fn check_models(
    index: usize,
    line: &MinerLine,
    context: &Context<'_>,
) -> Result<Owed, SummaryError> {
    if line.models.len() > MODEL_LINES_MAX {
        return Err(SummaryError::TooManyModelLines { line: index });
    }
    if !line.models.is_sorted_by(|a, b| (a.model, a.rate) < (b.model, b.rate)) {
        return Err(SummaryError::ModelOrder { line: index });
    }
    let mut sum = Owed::ZERO;
    for model in &line.models {
        if model.requests == 0 {
            return Err(SummaryError::NoRequests { line: index });
        }
        let counts = TokenCounts {
            prompt: model.prompt,
            cached: model.cached,
            completion: model.completion,
            reasoning: 0,
        };
        let tokens =
            Tokens::new(counts).map_err(|_| SummaryError::ImpossibleTokens { line: index })?;
        let card =
            context.rates.iter().find(|c| c.model() == model.model && c.version() == model.rate);
        let card = card.ok_or(SummaryError::UnknownRate { line: index })?;
        if model.owed > card.payout().priced(tokens) {
            return Err(SummaryError::OwedAboveRate { line: index });
        }
        sum = sum.checked_add(model.owed).ok_or(SummaryError::OwedSum { line: index })?;
    }
    debug_assert!(line.models.iter().all(|model| model.owed <= sum));
    Ok(sum)
}

// ------------------------------------------------------------------ settling

/// The most credits one epoch may report: one per UID.
pub const CREDITS_MAX: usize = PAYEES_MAX;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettledLine {
    pub hotkey: Hotkey,
    /// The alpha the chain credited, at the summary's price.
    pub credited: Units,
    pub carried: Carried,
}

/// Every line of one summary settled against what the chain credited.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settlement {
    pub epoch: EpochId,
    /// One per line of the summary, same order.
    pub lines: Vec<SettledLine>,
    /// Alpha credited to hotkeys the summary has no line for. Not ours to account for, but worth
    /// an alarm: another validator's row is paying.
    pub stray_alpha_rao: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SettleError {
    #[error("the credits are for another epoch")]
    Epoch,
    #[error("not one standing per line")]
    Standings,
    #[error("more credits than a subnet has UIDs")]
    TooManyCredits,
    #[error("a hotkey is credited twice")]
    DuplicateCredit,
    #[error("a hotkey has two lines: the summary was never audited")]
    DuplicateHotkey,
    #[error("line {line}: claim is not balance plus owed: the summary was never audited")]
    Claim { line: usize },
    #[error(transparent)]
    Carry(#[from] CarryError),
}

impl Settlement {
    /// The balance a hotkey leaves this epoch with: zero when it has no line.
    pub fn balance_of(&self, hotkey: &Hotkey) -> Owed {
        let line = self.lines.iter().find(|line| line.hotkey == *hotkey);
        line.map_or(Owed::ZERO, |line| line.carried.balance_after)
    }
    pub fn debug_check(&self, summary: &EpochSummary) {
        debug_assert_eq!(self.epoch, summary.epoch);
        debug_assert_eq!(self.lines.len(), summary.miners.len());
        for (settled, line) in self.lines.iter().zip(&summary.miners) {
            debug_assert_eq!(settled.hotkey, line.hotkey);
            debug_assert_eq!(settled.carried.claim, line.claim);
            settled.carried.debug_check();
        }
    }
}

/// Settles an audited summary against the chain's credits. `standings` are the ones `audit` (or
/// `build_summary`) returned for this summary.
pub fn settle_epoch(
    summary: &EpochSummary,
    standings: &[Standing],
    credited: &Credited,
) -> Result<Settlement, SettleError> {
    if credited.epoch != summary.epoch {
        return Err(SettleError::Epoch);
    }
    if standings.len() != summary.miners.len() {
        return Err(SettleError::Standings);
    }
    if has_duplicate_hotkeys(summary) {
        return Err(SettleError::DuplicateHotkey);
    }
    let credits = sorted_credits(credited)?;
    let payable = summary.miners.iter().zip(standings).filter(|(_, s)| **s == Standing::Payable);
    let total_claims = payable
        .fold(0u128, |sum, (line, _)| sum.saturating_add(u128::from(line.claim.units().get())));
    let split = PoolSplit { total_claims, pool: pool_value(&summary.pool) };
    let mut lines = Vec::with_capacity(summary.miners.len());
    let mut matched = 0u64;
    for (line, standing) in summary.miners.iter().zip(standings) {
        let found = credits.binary_search_by_key(&line.hotkey, |(hotkey, _)| *hotkey);
        let alpha_rao = found.ok().and_then(|at| credits.get(at)).map_or(0, |(_, rao)| *rao);
        matched = matched.saturating_add(alpha_rao);
        let credit = value(alpha_rao, summary.pool.units_per_alpha());
        let entitled = match standing {
            Standing::Payable => entitlement(line.claim, split),
            Standing::Deregistered | Standing::OwnerColdkey | Standing::BurnUid => Owed::ZERO,
        };
        let inputs = CarryInputs {
            balance_before: line.balance_before,
            owed: line.owed,
            credited: credit,
            entitled,
        };
        let carried = carry(inputs)?;
        if carried.claim != line.claim {
            return Err(SettleError::Claim { line: lines.len() });
        }
        lines.push(SettledLine { hotkey: line.hotkey, credited: credit, carried });
    }
    let all = credits.iter().fold(0u64, |sum, (_, rao)| sum.saturating_add(*rao));
    let settlement =
        Settlement { epoch: summary.epoch, lines, stray_alpha_rao: all.saturating_sub(matched) };
    settlement.debug_check(summary);
    Ok(settlement)
}

/// The credits sorted by hotkey, refused if a hotkey appears twice.
fn sorted_credits(credited: &Credited) -> Result<Vec<(Hotkey, u64)>, SettleError> {
    if credited.per_miner.len() > CREDITS_MAX {
        return Err(SettleError::TooManyCredits);
    }
    let mut credits = credited.per_miner.clone();
    credits.sort_unstable_by_key(|(hotkey, _)| *hotkey);
    if !credits.is_sorted_by(|a, b| a.0 < b.0) {
        return Err(SettleError::DuplicateCredit);
    }
    debug_assert_eq!(credits.len(), credited.per_miner.len());
    Ok(credits)
}

// ------------------------------------------------------------------ the chain of balances

/// What links one epoch's summary to the next, by name.
#[derive(Debug, Clone, Copy)]
pub struct LinkInputs<'a> {
    /// The earlier epoch, settled.
    pub settlement: &'a Settlement,
    /// Cash paid against balances between the two epochs. One entry per hotkey at most.
    pub top_ups: &'a [(Hotkey, Owed)],
    pub next: &'a EpochSummary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LinkError {
    #[error("the next summary is not for a later epoch of the same subnet")]
    Epoch,
    #[error("a hotkey has two lines in the next summary: it never passed an audit")]
    DuplicateHotkey,
    #[error("a hotkey has two lines in the settlement: it did not come from `settle_epoch`")]
    Settlement,
    #[error("more top-ups than lines")]
    TooManyTopUps,
    #[error("a hotkey is topped up twice")]
    TopUpDuplicate,
    #[error("a top-up for a hotkey with no balance, or above its balance")]
    TopUpAboveBalance,
    #[error("a balance left by the earlier epoch is missing from the next")]
    BalanceDropped,
    #[error("line {line}: balance_before is not what the earlier epoch left")]
    Balance { line: usize },
}

/// Checks that the next summary starts every miner from what the earlier epoch left: the
/// settled balance less any cash top-up, zero for a miner the earlier epoch did not know, and no
/// balance silently dropped.
pub fn audit_link(inputs: &LinkInputs<'_>) -> Result<(), LinkError> {
    let LinkInputs { settlement, top_ups, next } = *inputs;
    if !next.epoch.follows(&settlement.epoch) {
        return Err(LinkError::Epoch);
    }
    if has_duplicate_hotkeys(next) {
        // Two lines for one hotkey could each "find" the same balance and hide a dropped one.
        return Err(LinkError::DuplicateHotkey);
    }
    let expected = expected_balances(settlement, top_ups)?;
    let mut found = 0usize;
    for (index, line) in next.miners.iter().enumerate() {
        let at = expected.binary_search_by_key(&line.hotkey, |(hotkey, _)| *hotkey);
        let balance = at.ok().and_then(|at| expected.get(at)).map_or(Owed::ZERO, |(_, b)| *b);
        if line.balance_before != balance {
            return Err(LinkError::Balance { line: index });
        }
        if balance != Owed::ZERO {
            found = found.saturating_add(1);
        }
    }
    let owing = expected.iter().filter(|(_, balance)| *balance != Owed::ZERO).count();
    debug_assert!(found <= owing, "each balance is found at most once");
    if found < owing {
        return Err(LinkError::BalanceDropped);
    }
    Ok(())
}

/// A summary that passed `audit` has none; `settle_epoch` and `audit_link` may be handed one
/// that did not.
fn has_duplicate_hotkeys(summary: &EpochSummary) -> bool {
    let mut hotkeys: Vec<Hotkey> = summary.miners.iter().map(|line| line.hotkey).collect();
    hotkeys.sort_unstable();
    !hotkeys.is_sorted_by(|a, b| a < b)
}

/// Each hotkey's settled balance less its top-up, sorted by hotkey.
fn expected_balances(
    settlement: &Settlement,
    top_ups: &[(Hotkey, Owed)],
) -> Result<Vec<(Hotkey, Owed)>, LinkError> {
    if top_ups.len() > settlement.lines.len() {
        return Err(LinkError::TooManyTopUps);
    }
    let mut paid = top_ups.to_vec();
    paid.sort_unstable_by_key(|(hotkey, _)| *hotkey);
    if !paid.is_sorted_by(|a, b| a.0 < b.0) {
        return Err(LinkError::TopUpDuplicate);
    }
    let mut expected: Vec<(Hotkey, Owed)> =
        settlement.lines.iter().map(|line| (line.hotkey, line.carried.balance_after)).collect();
    expected.sort_unstable_by_key(|(hotkey, _)| *hotkey);
    if !expected.is_sorted_by(|a, b| a.0 < b.0) {
        return Err(LinkError::Settlement);
    }
    for (hotkey, cash) in &paid {
        let at = expected.binary_search_by_key(hotkey, |(known, _)| *known);
        let slot = at.ok().and_then(|at| expected.get_mut(at));
        let Some((_, balance)) = slot else {
            return Err(LinkError::TopUpAboveBalance);
        };
        *balance = balance.checked_sub(*cash).ok_or(LinkError::TopUpAboveBalance)?;
    }
    Ok(expected)
}
