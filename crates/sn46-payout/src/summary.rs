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

pub use sn46_types::epoch::Standing;
use sn46_types::epoch::{
    ConsensusMode, Credited, EpochSummary, MinerLine, ModelLine, Pool, PoolInputs,
    SUMMARY_BYTES_MAX, SUMMARY_LINES_MAX, TopUp, Watermarks,
};
use sn46_types::ids::{EpochId, Hotkey, Model, RateVersion, Uid};
use sn46_types::units::{Owed, RateCard, Units};

use crate::carry::{Carried, CarryError, CarryInputs, PoolSplit, carry, entitlement};
use crate::chain::value;
use sn46_types::epoch::WeightRow;

use crate::row::{BuildError, Claim, RowInputs, pool_value, row_from_claims};
use crate::{LINES_MAX, MODEL_LINES_MAX, PAYEES_MAX, RATES_MAX};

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
    /// The hotkey holding `uid`, if any. A scan: called once per summary, not per line.
    pub fn holder(&self, uid: Uid) -> Option<Payee> {
        self.payees.iter().find(|payee| payee.uid == uid).copied()
    }
    /// True when a hotkey of the owner's coldkey holds `uid`: the only UID whose weight the chain
    /// burns. Any other "burn UID" would pay whoever holds it (overnight review V1).
    pub fn owner_holds(&self, uid: Uid) -> bool {
        self.holder(uid).is_some_and(|payee| payee.owner_coldkey)
    }
}

/// The all-burn row, for when no audited row may be sent: refused unless the owner holds
/// `burn_uid`, so even the fallback cannot misdirect the pool.
pub fn burn_row(
    mode: ConsensusMode,
    burn_uid: Uid,
    metagraph: &Metagraph,
) -> Result<WeightRow, SummaryError> {
    if !metagraph.owner_holds(burn_uid) {
        return Err(SummaryError::BurnUidNotOwner);
    }
    let row = WeightRow::all_burn(mode, burn_uid);
    debug_assert!(row.entries().is_empty());
    debug_assert_eq!(row.burn(), (burn_uid, crate::WEIGHT_MAX));
    Ok(row)
}

/// Everything about an epoch that does not come from our own ledger. An auditor reads these from
/// the chain and from the published rate cards.
#[derive(Debug, Clone, Copy)]
pub struct Context<'a> {
    /// The epoch whose work is paid for.
    pub epoch: EpochId,
    /// The epoch the row is submitted in: the next one (C4).
    pub pay_epoch: EpochId,
    pub mode: ConsensusMode,
    /// The ledger rows the epoch covers, as recorded at close.
    pub watermarks: Watermarks,
    /// Cash paid against carried balances since the previous epoch; empty while top-ups are off.
    pub top_ups: &'a [TopUp],
    /// Digest of the previous summary's signed bytes; all zero for the first.
    pub previous: [u8; 32],
    pub pool: Pool,
    /// Must be held by a hotkey of the owner's coldkey in `metagraph`.
    pub burn_uid: Uid,
    pub metagraph: &'a Metagraph,
    /// Every rate card a model line may cite, one per (model, version), at most `RATES_MAX`.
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
    pub row: WeightRow,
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
    #[error("not the epoch the row is paid in")]
    PayEpoch,
    #[error("not the watermarks the ledger recorded")]
    Watermarks,
    #[error("not the burn UID")]
    BurnUid,
    #[error("the burn UID is not held by the owner's coldkey")]
    BurnUidNotOwner,
    #[error("more rate cards than an epoch may cite")]
    TooManyRates,
    #[error("two rate cards for one model and version")]
    DuplicateRate,
    #[error("not the top-ups that were paid")]
    TopUps,
    #[error("a hotkey has two top-ups")]
    DuplicateTopUp,
    #[error("more top-ups than a summary can carry")]
    TooManyTopUps,
    #[error("larger than a summary's canonical bytes may be")]
    TooLarge,
    #[error("line {line}: not the standing the metagraph gives")]
    Standing { line: usize },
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
    #[error("two payable lines name one UID")]
    DuplicateUid,
}

/// What an audit recomputed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Audited {
    pub row: WeightRow,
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
    if let Some(line) = miners.iter().position(|m| m.models.len() > MODEL_LINES_MAX) {
        return Err(SummaryError::TooManyModelLines { line });
    }
    let mut lines: Vec<MinerLine> = miners.into_iter().map(|m| draft_line(context, m)).collect();
    lines.sort_unstable_by_key(|line| (line.uid, line.hotkey));
    // The summary's own bounds, before anything is copied: what is built must parse back.
    if context.top_ups.len() > SUMMARY_LINES_MAX {
        return Err(SummaryError::TooManyTopUps);
    }
    let mut top_ups = context.top_ups.to_vec();
    top_ups.sort_unstable_by_key(|t| t.hotkey);
    check_top_ups(&top_ups)?;
    let mut summary = EpochSummary {
        claim_epoch: context.epoch,
        pay_epoch: context.pay_epoch,
        mode: context.mode,
        previous: context.previous,
        watermarks: context.watermarks,
        pool: context.pool,
        burn_uid: context.burn_uid,
        burn_weight: 0,
        top_ups,
        miners: lines,
    };
    // Every check once (overnight review V5: they ran three times); the debug pair below is
    // the only second run.
    let Evaluated { standings, claims } = evaluate(&summary, context)?;
    for (line, standing) in summary.miners.iter_mut().zip(&standings) {
        line.standing = *standing;
    }
    let row = row_of(context, &claims)?;
    for (line, standing) in summary.miners.iter_mut().zip(&standings) {
        line.weight = line_weight(&row, line.uid, *standing);
    }
    summary.burn_weight = row.burn().1;
    check_size(&summary)?;
    // Pair: what was just built passes the audit a stranger would run.
    debug_assert_eq!(
        audit(&summary, context),
        Ok(Audited { row: row.clone(), standings: standings.clone() })
    );
    Ok(BuiltEpoch { summary, row, standings })
}

/// One top-up per hotkey, in hotkey order: a summary with two for one hotkey would not parse back
/// (it would not be canonical). Shared by building and auditing.
fn check_top_ups(top_ups: &[TopUp]) -> Result<(), SummaryError> {
    if top_ups.len() > SUMMARY_LINES_MAX {
        return Err(SummaryError::TooManyTopUps);
    }
    if top_ups.windows(2).any(|pair| matches!(pair, [a, b] if a.hotkey >= b.hotkey)) {
        return Err(SummaryError::DuplicateTopUp);
    }
    Ok(())
}

/// The bounds the parser enforces, checked on the structure before anything is serialised, so an
/// oversized summary is refused without building its bytes.
fn check_bounds(summary: &EpochSummary) -> Result<(), SummaryError> {
    if summary.miners.len() > LINES_MAX {
        return Err(SummaryError::TooManyLines);
    }
    if let Some(line) = summary.miners.iter().position(|m| m.models.len() > MODEL_LINES_MAX) {
        return Err(SummaryError::TooManyModelLines { line });
    }
    check_top_ups(&summary.top_ups)
}

/// A summary whose canonical bytes exceed what `EpochSummary::parse` reads could never be
/// published or audited from its bytes, so it is refused where it is built and where it is
/// audited.
fn check_size(summary: &EpochSummary) -> Result<(), SummaryError> {
    if summary.to_bytes().len() > SUMMARY_BYTES_MAX {
        return Err(SummaryError::TooLarge);
    }
    Ok(())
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
    MinerLine {
        hotkey,
        uid,
        standing: Standing::Payable,
        balance_before,
        owed,
        claim,
        weight: 0,
        models,
    }
}

/// The weight a line must carry given the row.
fn line_weight(row: &WeightRow, uid: Uid, standing: Standing) -> u16 {
    debug_assert!(standing != Standing::Payable || uid != row.burn().0);
    match standing {
        Standing::Payable => row.weight_of(uid),
        Standing::Deregistered | Standing::OwnerColdkey | Standing::BurnUid => 0,
    }
}

/// Recomputes a summary from nothing but its own lines and the context, and refuses it unless
/// every figure in it is the one recomputed.
pub fn audit(summary: &EpochSummary, context: &Context<'_>) -> Result<Audited, SummaryError> {
    check_bounds(summary)?;
    check_size(summary)?;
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

/// What the checks found: every line's standing and the claims the row pays.
struct Evaluated {
    standings: Vec<Standing>,
    claims: Vec<Claim>,
}

/// The header, the order and every line, each checked once: the standing every line earns from
/// the metagraph and the claims of the payable ones. Does not look at the standings the lines
/// carry; `recompute` compares those.
fn evaluate(summary: &EpochSummary, context: &Context<'_>) -> Result<Evaluated, SummaryError> {
    check_header(summary, context)?;
    check_order(summary)?;
    let rates = rate_table(context.rates)?;
    let mut standings = Vec::with_capacity(summary.miners.len());
    let mut claims = Vec::with_capacity(summary.miners.len());
    for (index, line) in summary.miners.iter().enumerate() {
        let standing = check_line(index, line, context.metagraph, context.burn_uid, &rates)?;
        if standing == Standing::Payable {
            claims.push(Claim { uid: line.uid, amount: line.claim });
        }
        standings.push(standing);
    }
    debug_assert_eq!(standings.len(), summary.miners.len());
    debug_assert!(claims.len() <= standings.len());
    Ok(Evaluated { standings, claims })
}

/// The row the payable claims give.
fn row_of(context: &Context<'_>, claims: &[Claim]) -> Result<WeightRow, SummaryError> {
    let inputs =
        RowInputs { mode: context.mode, pool: context.pool, burn_uid: context.burn_uid, claims };
    // Cannot fail: payable lines are lines of distinct registered hotkeys, each with the UID the
    // metagraph gives it, and a metagraph has at most `PAYEES_MAX` of those.
    debug_assert!(claims.len() <= PAYEES_MAX);
    let built = row_from_claims(&inputs).map_err(|error| match error {
        BuildError::TooManyClaims => SummaryError::TooManyLines,
        BuildError::DuplicateUid => SummaryError::DuplicateUid,
    })?;
    debug_assert!(built.excluded.is_empty(), "payable lines have distinct UIDs, none the burn's");
    debug_assert!(context.metagraph.owner_holds(built.row.burn().0), "checked in the header");
    Ok(built.row)
}

/// Everything but the weights: the header, the order, every line's sums and standing, and the
/// row those give.
fn recompute(summary: &EpochSummary, context: &Context<'_>) -> Result<Audited, SummaryError> {
    let Evaluated { standings, claims } = evaluate(summary, context)?;
    let wrong = summary.miners.iter().zip(&standings).position(|(line, s)| line.standing != *s);
    if let Some(line) = wrong {
        return Err(SummaryError::Standing { line });
    }
    let row = row_of(context, &claims)?;
    debug_assert_eq!(row.burn().0, context.burn_uid);
    Ok(Audited { row, standings })
}

/// The rate cards sorted by (model, version) for lookup; refused when there are too many or two
/// share a key (overnight review V6: the lookup was a scan per model line, over any number).
fn rate_table(rates: &[RateCard]) -> Result<Vec<RateCard>, SummaryError> {
    if rates.len() > RATES_MAX {
        return Err(SummaryError::TooManyRates);
    }
    let mut table = rates.to_vec();
    table.sort_unstable_by_key(rate_key);
    if !table.is_sorted_by(|a, b| rate_key(a) < rate_key(b)) {
        return Err(SummaryError::DuplicateRate);
    }
    debug_assert_eq!(table.len(), rates.len());
    Ok(table)
}

fn rate_key(card: &RateCard) -> (Model, RateVersion) {
    (card.model(), card.version())
}

fn check_header(summary: &EpochSummary, context: &Context<'_>) -> Result<(), SummaryError> {
    if summary.claim_epoch != context.epoch {
        return Err(SummaryError::Epoch);
    }
    // Work of epoch N is paid in N+1, never later (ADR 0009).
    if summary.pay_epoch != context.pay_epoch
        || !summary.pay_epoch.immediately_follows(&summary.claim_epoch)
    {
        return Err(SummaryError::PayEpoch);
    }
    if summary.watermarks != context.watermarks {
        return Err(SummaryError::Watermarks);
    }
    if summary.burn_uid != context.burn_uid {
        return Err(SummaryError::BurnUid);
    }
    if !context.metagraph.owner_holds(context.burn_uid) {
        return Err(SummaryError::BurnUidNotOwner);
    }
    let mut paid = context.top_ups.to_vec();
    paid.sort_unstable_by_key(|t| t.hotkey);
    if summary.top_ups != paid {
        return Err(SummaryError::TopUps);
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
    // A pool that saturated cannot be read back from its inputs, so it cannot be published.
    let inputs = PoolInputs {
        alpha_rao: summary.pool.alpha_rao(),
        units_per_alpha: summary.pool.units_per_alpha(),
    };
    if Pool::try_new(inputs).is_err() {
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
    metagraph: &Metagraph,
    burn_uid: Uid,
    rates: &[RateCard],
) -> Result<Standing, SummaryError> {
    if line.models.is_empty() && line.balance_before == Owed::ZERO {
        return Err(SummaryError::EmptyLine { line: index });
    }
    let owed = check_models(index, line, rates)?;
    if line.owed != owed {
        return Err(SummaryError::OwedSum { line: index });
    }
    if line.balance_before.checked_add(line.owed) != Some(line.claim) {
        return Err(SummaryError::Claim { line: index });
    }
    debug_assert!(line.claim >= line.owed);
    let Some(payee) = metagraph.find(&line.hotkey) else {
        return Ok(Standing::Deregistered);
    };
    if payee.uid != line.uid {
        return Err(SummaryError::Uid { line: index });
    }
    if line.uid == burn_uid {
        return Ok(Standing::BurnUid);
    }
    if payee.owner_coldkey {
        return Ok(Standing::OwnerColdkey);
    }
    Ok(Standing::Payable)
}

/// The model lines of one miner: ordered, each within its rate card (`rates` from
/// `rate_table`). Returns their sum.
fn check_models(index: usize, line: &MinerLine, rates: &[RateCard]) -> Result<Owed, SummaryError> {
    debug_assert!(rates.is_sorted_by(|a, b| rate_key(a) < rate_key(b)));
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
        let tokens = model.tokens;
        let found = rates.binary_search_by_key(&(model.model, model.rate), rate_key);
        let card = found.ok().and_then(|at| rates.get(at));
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

/// Credited above the claims by more than this many thousandths of them raises the alarm (P5).
/// Our own row never pays past a claim, so beyond a few rao of the chain's rounding an excess
/// means another validator's row is paying, or the price moved between building and valuing.
pub const EXCESS_ALARM_PERMILLE: u32 = 10;

/// Epochs in a row with nothing owed after which a balance below one weight step is written off
/// (P2): 30 six-hour epochs, 7.5 days. A miner who earns again within them keeps the balance.
pub const DUST_IDLE_EPOCHS: u32 = 30;

/// Why a balance was written off (P2); the signer logs `DustWrittenOff` with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteOffReason {
    /// `DUST_IDLE_EPOCHS` epochs in a row with nothing owed.
    Idle,
    /// The hotkey holds no UID: no row can pay it any more.
    Deregistered,
}

impl WriteOffReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Deregistered => "deregistered",
        }
    }
}

/// A balance below one weight step given up (P2): no row could pay it, and keeping it would keep
/// a summary line for ever.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteOff {
    pub amount: Owed,
    pub why: WriteOffReason,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettledLine {
    pub hotkey: Hotkey,
    /// The alpha the chain credited, at the summary's price.
    pub credited: Units,
    pub carried: Carried,
    /// Epochs in a row, this one included, in which the hotkey was owed nothing.
    pub idle_epochs: u32,
    /// The whole balance after the epoch, when it was written off (P2).
    pub written_off: Option<WriteOff>,
}

impl SettledLine {
    /// What the next epoch starts from: the balance after the epoch, less any write-off.
    pub fn carried_forward(&self) -> Owed {
        let written = self.written_off.map_or(Owed::ZERO, |off| off.amount);
        let forward = self.carried.balance_after.checked_sub(written);
        debug_assert!(forward.is_some(), "a write-off is never more than the balance");
        forward.unwrap_or(Owed::ZERO)
    }
}

/// Every line of one summary settled against what the chain credited.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settlement {
    pub epoch: EpochId,
    /// The ledger rows the settled summary covered: the next must start where these end.
    pub watermarks: Watermarks,
    /// One per line of the summary, same order.
    pub lines: Vec<SettledLine>,
    /// Alpha credited to hotkeys the summary has no line for. Not ours to account for, but worth
    /// an alarm: another validator's row is paying.
    pub stray_alpha_rao: u64,
    /// The payable claims of the epoch, summed.
    pub claimed: u128,
    /// Credited on top of the claims: every line's excess plus the stray alpha, both valued at
    /// the summary's price.
    pub excess: u128,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SettleError {
    /// Credits are labelled by the epoch whose end paid them, which for this summary is its pay
    /// epoch, the one after the work (C4).
    #[error("the credits were not paid at the end of this summary's pay epoch")]
    Epoch,
    #[error("not the standings the summary's lines carry")]
    Standings,
    #[error("more credits than a subnet has UIDs")]
    TooManyCredits,
    #[error("a hotkey has two lines: the summary was never audited")]
    DuplicateHotkey,
    #[error("line {line}: claim is not balance plus owed: the summary was never audited")]
    Claim { line: usize },
    #[error("the previous settlement is not for an earlier epoch")]
    Previous,
    #[error(transparent)]
    Carry(#[from] CarryError),
}

impl Settlement {
    /// The excess in thousandths of what was claimed, rounded up (saturating), when it is above
    /// `EXCESS_ALARM_PERMILLE` (P5); the signer logs `ExcessCredit` with it. The comparison is
    /// exact: 10.15 permille is above the line though it truncates to 10 (Codex pass 1). An excess
    /// with nothing claimed is always above the line.
    pub fn excess_alarm(&self) -> Option<u32> {
        if self.excess == 0 {
            return None;
        }
        let line = self.claimed.saturating_mul(u128::from(EXCESS_ALARM_PERMILLE));
        if self.excess.saturating_mul(1_000) <= line {
            return None;
        }
        // Ceiling division: an exact ratio is reported as it is (Codex pass 2: floor + 1 said 21
        // for exactly 20); zero claimed has no ratio and reports the most.
        let scaled = self.excess.saturating_mul(1_000);
        let permille = (self.claimed > 0)
            .then(|| scaled.div_ceil(self.claimed))
            .map_or(u32::MAX, |p| u32::try_from(p).unwrap_or(u32::MAX));
        debug_assert!(permille > EXCESS_ALARM_PERMILLE, "rounded up past the line");
        debug_assert!(self.claimed > 0 || permille == u32::MAX, "nothing claimed: always above");
        Some(permille)
    }
    /// The balance a hotkey leaves this epoch with, after any write-off: zero when it has no
    /// line.
    pub fn balance_of(&self, hotkey: &Hotkey) -> Owed {
        let line = self.lines.iter().find(|line| line.hotkey == *hotkey);
        line.map_or(Owed::ZERO, SettledLine::carried_forward)
    }
    /// The idle count a hotkey leaves this epoch with: zero when it has no line.
    fn idle_of(&self, hotkey: &Hotkey) -> u32 {
        let line = self.lines.iter().find(|line| line.hotkey == *hotkey);
        line.map_or(0, |line| line.idle_epochs)
    }
    pub fn debug_check(&self, summary: &EpochSummary) {
        debug_assert_eq!(self.epoch, summary.claim_epoch);
        debug_assert_eq!(self.watermarks, summary.watermarks);
        debug_assert_eq!(self.lines.len(), summary.miners.len());
        for (settled, line) in self.lines.iter().zip(&summary.miners) {
            debug_assert_eq!(settled.hotkey, line.hotkey);
            debug_assert_eq!(settled.carried.claim, line.claim);
            settled.carried.debug_check();
            debug_assert!(settled.written_off.is_none_or(|off| off.amount
                == settled.carried.balance_after
                && off.amount > Owed::ZERO));
        }
    }
}

/// Settles an audited summary against the chain's credits. `standings` are the ones `audit` (or
/// `build_summary`) returned for this summary, and must be the ones its lines carry: who is
/// entitled is never the caller's to change (overnight review V3). The credits are those read at
/// the end of the summary's pay epoch, and settle its claim epoch (C4): work of epoch N is paid by
/// the row submitted in N+1, at N+1's end.
pub fn settle_epoch(
    summary: &EpochSummary,
    standings: &[Standing],
    credited: &Credited,
    previous: Option<&Settlement>,
) -> Result<Settlement, SettleError> {
    if credited.epoch() != summary.pay_epoch {
        return Err(SettleError::Epoch);
    }
    if standings.len() != summary.miners.len()
        || summary.miners.iter().zip(standings).any(|(line, standing)| line.standing != *standing)
    {
        return Err(SettleError::Standings);
    }
    if has_duplicate_hotkeys(summary) {
        return Err(SettleError::DuplicateHotkey);
    }
    // The idle counts come from the settlement before this one (P2).
    if previous.is_some_and(|earlier| !summary.claim_epoch.follows(&earlier.epoch)) {
        return Err(SettleError::Previous);
    }
    let credits = sorted_credits(credited)?;
    let terms = LineTerms::of(summary, standings);
    let mut lines = Vec::with_capacity(summary.miners.len());
    let mut matched = 0u64;
    for (index, (line, standing)) in summary.miners.iter().zip(standings).enumerate() {
        let found = credits.binary_search_by_key(&line.hotkey, |(hotkey, _)| *hotkey);
        let alpha_rao = found.ok().and_then(|at| credits.get(at)).map_or(0, |(_, rao)| *rao);
        matched = matched.saturating_add(alpha_rao);
        let idle_before = previous.map_or(0, |earlier| earlier.idle_of(&line.hotkey));
        lines.push(settle_line(index, line, *standing, (alpha_rao, idle_before), &terms)?);
    }
    let all = credits.iter().fold(0u64, |sum, (_, rao)| sum.saturating_add(*rao));
    let stray_alpha_rao = all.saturating_sub(matched);
    let stray = u128::from(value(stray_alpha_rao, summary.pool.units_per_alpha()).get());
    let excess = lines
        .iter()
        .fold(stray, |sum, line| sum.saturating_add(u128::from(line.carried.excess.get())));
    debug_assert_eq!(lines.len(), summary.miners.len(), "one settled line per summary line");
    debug_assert!(excess >= stray, "the stray credit is part of the excess");
    let settlement = Settlement {
        epoch: summary.claim_epoch,
        watermarks: summary.watermarks,
        lines,
        stray_alpha_rao,
        claimed: terms.split.total_claims,
        excess,
    };
    settlement.debug_check(summary);
    Ok(settlement)
}

/// What settling one line needs besides the line, by name.
struct LineTerms {
    split: PoolSplit,
    units_per_alpha: u64,
    /// The row's sum: one weight pays `pool / row_sum`.
    row_sum: u128,
}

impl LineTerms {
    fn of(summary: &EpochSummary, standings: &[Standing]) -> Self {
        let payable =
            summary.miners.iter().zip(standings).filter(|(_, s)| **s == Standing::Payable);
        let total_claims = payable
            .fold(0u128, |sum, (line, _)| sum.saturating_add(u128::from(line.claim.units().get())));
        let row_sum = summary.miners.iter().fold(u128::from(summary.burn_weight), |sum, line| {
            sum.saturating_add(line.weight.into())
        });
        debug_assert!(row_sum > 0, "an audited summary's row is never empty");
        Self {
            split: PoolSplit { total_claims, pool: pool_value(&summary.pool) },
            units_per_alpha: summary.pool.units_per_alpha(),
            row_sum,
        }
    }
}

/// One line against its credit (in rao) and the hotkey's idle count before this epoch.
fn settle_line(
    index: usize,
    line: &MinerLine,
    standing: Standing,
    (alpha_rao, idle_before): (u64, u32),
    terms: &LineTerms,
) -> Result<SettledLine, SettleError> {
    let credit = value(alpha_rao, terms.units_per_alpha);
    let entitled = match standing {
        Standing::Payable => entitlement(line.claim, terms.split),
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
        return Err(SettleError::Claim { line: index });
    }
    let idle_epochs = if line.owed == Owed::ZERO { idle_before.saturating_add(1) } else { 0 };
    debug_assert!(idle_epochs == 0 || idle_epochs > idle_before || idle_before == u32::MAX);
    let written_off = write_off(carried.balance_after, standing, idle_epochs, terms);
    debug_assert!(written_off.is_none_or(|off| off.amount == carried.balance_after));
    Ok(SettledLine { hotkey: line.hotkey, credited: credit, carried, idle_epochs, written_off })
}

/// P2: a balance below one weight step (even one weight of this row would pay past it, so no row
/// of this size can pay it) is written off whole once the hotkey is deregistered or has been
/// idle `DUST_IDLE_EPOCHS` epochs. A pool worth nothing has no step: nothing is written off.
fn write_off(
    balance: Owed,
    standing: Standing,
    idle_epochs: u32,
    terms: &LineTerms,
) -> Option<WriteOff> {
    if balance == Owed::ZERO {
        return None;
    }
    let units = u128::from(balance.units().get());
    if units.saturating_mul(terms.row_sum) >= terms.split.pool {
        return None;
    }
    let why = if standing == Standing::Deregistered {
        WriteOffReason::Deregistered
    } else if idle_epochs >= DUST_IDLE_EPOCHS {
        WriteOffReason::Idle
    } else {
        return None;
    };
    debug_assert!(units.saturating_mul(terms.row_sum) < terms.split.pool, "below one step");
    debug_assert!(balance > Owed::ZERO);
    Some(WriteOff { amount: balance, why })
}

/// The credits sorted by hotkey, refused if a hotkey appears twice.
/// `Credited` is sorted with no hotkey twice by construction (T8); this only bounds it.
fn sorted_credits(credited: &Credited) -> Result<Vec<(Hotkey, u64)>, SettleError> {
    if credited.per_miner().len() > CREDITS_MAX {
        return Err(SettleError::TooManyCredits);
    }
    let credits: Vec<(Hotkey, u64)> =
        credited.per_miner().iter().map(|(hotkey, rao)| (*hotkey, rao.get())).collect();
    debug_assert!(credits.is_sorted_by(|a, b| a.0 < b.0), "sorted and unique by construction");
    Ok(credits)
}

// ------------------------------------------------------------------ the chain of balances

/// What links one epoch's summary to the next, by name.
#[derive(Debug, Clone, Copy)]
pub struct LinkInputs<'a> {
    /// The earlier epoch, settled.
    pub settlement: &'a Settlement,
    pub next: &'a EpochSummary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LinkError {
    #[error("the next summary is not for a later epoch of the same subnet")]
    Epoch,
    #[error("the next summary's ledger rows do not start where the earlier one's ended")]
    Watermarks,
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
    let LinkInputs { settlement, next } = *inputs;
    if !next.claim_epoch.follows(&settlement.epoch) {
        return Err(LinkError::Epoch);
    }
    // Overlapping rows would be paid twice, a gap never (overnight review V2). The epochs may
    // skip: a validator that was down closes the next epoch over every row since.
    if !next.watermarks.follows(&settlement.watermarks) {
        return Err(LinkError::Watermarks);
    }
    if has_duplicate_hotkeys(next) {
        // Two lines for one hotkey could each "find" the same balance and hide a dropped one.
        return Err(LinkError::DuplicateHotkey);
    }
    let top_ups: Vec<(Hotkey, Owed)> = next.top_ups.iter().map(|t| (t.hotkey, t.amount)).collect();
    let expected = expected_balances(settlement, &top_ups)?;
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

/// Each hotkey's settled balance, less any write-off and its top-up, sorted by hotkey.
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
        settlement.lines.iter().map(|line| (line.hotkey, line.carried_forward())).collect();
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
