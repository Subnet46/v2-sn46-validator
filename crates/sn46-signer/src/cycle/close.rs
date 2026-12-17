//! Closing epoch N at its end: the watermark the ledger recorded for it (under the epoch-close
//! lock, so every settlement up to it is committed, C2), the facts, the summary, its signature,
//! stored.

use sn46_chain::ChainClient;
use sn46_epoch::close::{Closing, gather, stored_price};
use sn46_epoch::source::{Earlier, EpochSource, StoredSummary};
use sn46_epoch::view::PoolPrice;
use sn46_epoch::{EpochError, epoch_between, key_of};
use sn46_hop::signed::{sign_summary, summary_hash};
use sn46_log::events::EpochEvent;
use sn46_payout::summary::{Standing, build_summary};
use sn46_types::epoch::{EpochSummary, WeightRow};
use sn46_types::ids::{Block, EpochId};
use sn46_types::units::Owed;

use super::audit::Auditor;
use super::report::{Outcome, Step, Wait};
use super::state::{Audit, Planned};
use super::{CLOSE_LIMIT, Primary, bounded, now};
use crate::{Signer, SignerError};

/// One closed epoch: the summary it followed (whose settlement gave it its balances and gives
/// its own settlement the idle counts), its summary as stored, the row it gives and the
/// standings the settlement needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Closed {
    pub earlier: Option<Earlier>,
    pub summary: EpochSummary,
    pub stored: StoredSummary,
    pub row: WeightRow,
    pub standings: Vec<Standing>,
}

/// Closes `claim` over the work up to the watermark recorded for it (none yet: the close waits),
/// its pool valued at the price `fresh` gives. Run again for the same epoch (a restart, a retry),
/// it rebuilds the same summary from the recorded watermark and the stored summary's own price,
/// asks for no fresh one, and refuses if another summary is stored.
pub async fn close_epoch<C: ChainClient, S: EpochSource>(
    signer: &Signer<C, S>,
    claim: EpochId,
    fresh: impl AsyncFnOnce() -> Result<PoolPrice, SignerError>,
) -> Result<Closed, SignerError> {
    let Signer { source, chain, config, key, .. } = signer;
    let epoch_key = key_of(&claim)?;
    let Some(watermark) = source.watermark_at(epoch_key).await? else {
        return Err(SignerError::NoWatermark);
    };
    let price = match stored_price(source, epoch_key).await? {
        Some(stored) => stored,
        None => fresh().await?,
    };
    let facts = gather(source, chain, config, Closing { claim, watermark, price }).await?;
    let built = build_summary(&facts.context(), facts.miners.clone())?;
    let stored = StoredSummary {
        key: epoch_key,
        hash: summary_hash(&built.summary),
        previous: facts.predecessor(),
        bytes: built.summary.to_bytes(),
        signature: sign_summary(key, &built.summary).to_vec(),
    };
    // Insert-once: the answer is what is stored, ours or one stored before.
    let kept = source.store_summary(&stored).await?;
    if kept.hash != stored.hash {
        return Err(SignerError::OtherSummaryStored);
    }
    debug_assert_eq!(built.standings.len(), built.summary.miners.len());
    let (summary, row, standings) = (built.summary, built.row, built.standings);
    Ok(Closed { earlier: facts.earlier, summary, stored, row, standings })
}

/// A close that did not store its summary: what it waits for, or its failure.
fn waits_for(error: &SignerError) -> Option<Wait> {
    match error {
        SignerError::NoWatermark => Some(Wait::Watermark),
        SignerError::Epoch(EpochError::Ledger(_)) => Some(Wait::LedgerEndpoint),
        SignerError::Price(_) => Some(Wait::Quote),
        SignerError::Epoch(EpochError::Unsettled) => Some(Wait::PreviousUnsettled),
        _ => None,
    }
}

impl<C: ChainClient, S: EpochSource, A: Auditor> Primary<C, S, A> {
    /// The close owed for this epoch, tried at its boundary and again every tick until it is
    /// stored: a passing failure (the previous row not yet settled, a node or database blip) no
    /// longer costs the miners the epoch. Closing is idempotent (the watermark is recorded once
    /// per epoch and the summary's hash checked). Fail closed the first time it does not pass
    /// whole, wait or failure: a stored close stays planned as burn (to be settled), and the burn
    /// row goes (signer Codex pass 1). The close's step and its audit's.
    pub(super) async fn close_if_due(&mut self) -> (Step, Step) {
        let Some(pending) = self.state.pending_close() else { return Default::default() };
        debug_assert_eq!(
            Some(pending.to),
            self.state.boundary(),
            "a close is of the cursor's epoch"
        );
        let claim = match self.epoch_ended_at(pending.to).await {
            Ok(claim) => claim,
            Err(e) => {
                self.state.close_failed();
                let outcome = self.failure(e, Some(pending.to)).await;
                return (Step { epoch: self.epoch, outcome }, Step::default());
            }
        };
        let epoch = Some(claim);
        let (close, audit) = match bounded(CLOSE_LIMIT, "close", self.close_and_plan(claim)).await {
            Ok(Outcome::Done) => {
                self.state.close_done();
                return (
                    Step { epoch, outcome: Outcome::Done },
                    Step { epoch, outcome: Outcome::Done },
                );
            }
            Ok(audit) => (Outcome::Done, audit),
            Err(e) => match waits_for(&e) {
                Some(wait) => (Outcome::Waiting(wait), Outcome::NotDue),
                None => (self.failure(e, Some(claim.end())).await, Outcome::NotDue),
            },
        };
        // A summary stored before the failure is taken up for settlement.
        let _ = self.adopt_unsettled().await;
        self.state.close_failed();
        (Step { epoch, outcome: close }, Step { epoch, outcome: audit })
    }

    /// The chain's epoch that ended at `end`: from the boundary before it, as the chain has it,
    /// never from the last boundary this process happened to see. After boundaries missed (the
    /// node out of reach over them) the two differ, and an epoch stretched back over the missed
    /// ones would overlap the summary its close starts from when that is a newer checkpoint of
    /// the reference validator: stored, and then never settled. The work of the missed epochs
    /// is in the close all the same, which runs from that summary's watermark.
    async fn epoch_ended_at(&self, end: Block) -> Result<EpochId, SignerError> {
        if let Some(named) = self.epoch.filter(|epoch| epoch.end() == end) {
            return Ok(named);
        }
        let config = self.signer.config;
        let before = Block::new(end.get().saturating_sub(1));
        let previous = self.signer.chain.last_epoch_at(config.netuid, before).await?;
        epoch_between(config.network, config.netuid, previous, end).ok_or(SignerError::EmptyEpoch)
    }

    /// Closes `claim`, has it audited and plans it. The audit's outcome once the close is stored;
    /// an error when it is not.
    async fn close_and_plan(&mut self, claim: EpochId) -> Result<Outcome, SignerError> {
        let quotes = &mut self.price;
        let quote =
            async || Ok(PoolPrice::TaoUsdCents(quotes.current(std::time::Instant::now()).await?));
        let closed = close_epoch(&self.signer, claim, quote).await?;
        let total = closed
            .summary
            .miners
            .iter()
            .fold(Owed::ZERO, |sum, l| sum.checked_add(l.claim).unwrap_or(sum));
        self.log.log(
            now(),
            &EpochEvent::Closed {
                epoch: claim,
                miners: u32::try_from(closed.summary.miners.len()).unwrap_or(u32::MAX),
                total_claim: total,
                pool_units: closed.summary.pool.value().get(),
            },
        );
        let key = key_of(&claim)?;
        // The close is stored: whatever the audit does, it is planned (as burn when the audit
        // cannot run) so it is sent and settled; else every later close waits for it forever.
        let audited = self.audit_now(key, &closed.stored.hash, CLOSE_LIMIT).await;
        let audit = if audited == Outcome::Done { Audit::Passed } else { Audit::NotPassed };
        self.state.plan(Planned { closed, audit })?;
        Ok(audited)
    }
}
