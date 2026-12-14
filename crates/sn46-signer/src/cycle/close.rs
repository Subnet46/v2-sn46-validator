//! Closing epoch N at its end: the watermark the ledger recorded for it (under the epoch-close
//! lock, so every settlement up to it is committed, C2), the facts, the summary, its signature,
//! stored.

use sn46_chain::ChainClient;
use sn46_epoch::close::{CloseFacts, Closing, gather, stored_price};
use sn46_epoch::source::{EpochSource, StoredSummary};
use sn46_epoch::view::PoolPrice;
use sn46_epoch::{epoch_between, key_of};
use sn46_hop::signed::{sign_summary, summary_hash};
use sn46_log::events::EpochEvent;
use sn46_payout::summary::{Standing, build_summary};
use sn46_types::epoch::{EpochSummary, WeightRow};
use sn46_types::ids::{Block, EpochId};
use sn46_types::units::Owed;

use super::audit::{Auditor, audited_ok};
use super::state::{Audit, Planned};
use super::{CLOSE_LIMIT, Primary, bounded, now};
use crate::{Signer, SignerError};

/// One closed epoch: its summary as stored, the row it gives and the standings the settlement
/// needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Closed {
    pub facts: CloseFacts,
    pub summary: EpochSummary,
    pub stored: StoredSummary,
    pub row: WeightRow,
    pub standings: Vec<Standing>,
}

/// Closes `claim`, its pool valued at `price`, over the work up to the watermark recorded for it
/// (none yet: the close waits). Run again for the same epoch (a restart), it rebuilds the same
/// summary from the recorded watermark and the stored summary's own price, and refuses if another
/// one is stored.
pub async fn close_epoch<C: ChainClient, S: EpochSource>(
    signer: &Signer<C, S>,
    claim: EpochId,
    price: PoolPrice,
) -> Result<Closed, SignerError> {
    let Signer { source, chain, config, key, .. } = signer;
    let epoch_key = key_of(&claim)?;
    let Some(watermark) = source.watermark_at(epoch_key).await? else {
        return Err(SignerError::Ledger("no watermark is recorded for the epoch yet".into()));
    };
    let price = stored_price(source, epoch_key).await?.unwrap_or(price);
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
    Ok(Closed { facts, summary: built.summary, stored, row: built.row, standings: built.standings })
}

impl<C: ChainClient, S: EpochSource, A: Auditor> Primary<C, S, A> {
    /// The close owed for this epoch, tried at its boundary and again every tick until it is
    /// stored: a passing failure (the previous row not yet settled, a node or database blip) no
    /// longer costs the miners the epoch. Closing is idempotent (the watermark is recorded once
    /// per epoch and the summary's hash checked). Fail closed on the first failure: a stored close
    /// stays planned as burn (to be settled), and the burn row goes (signer Codex pass 1).
    pub(super) async fn close_if_due(&mut self) -> Result<(), SignerError> {
        let Some(pending) = self.state.pending_close() else { return Ok(()) };
        debug_assert_eq!(
            Some(pending.to),
            self.state.boundary(),
            "a close is of the cursor's epoch"
        );
        let closed =
            bounded(CLOSE_LIMIT, "close", self.close_and_plan(pending.from, pending.to)).await;
        if closed.is_ok() {
            self.state.close_done();
            return closed;
        }
        // A summary stored before the failure is taken up for settlement.
        let _ = self.adopt_unsettled().await;
        self.state.close_failed();
        closed
    }

    async fn close_and_plan(&mut self, previous: Block, epoch: Block) -> Result<(), SignerError> {
        let config = self.signer.config;
        let claim = epoch_between(config.network, config.netuid, previous, epoch)
            .ok_or(SignerError::Ledger("an epoch of no blocks".into()))?;
        let cents = self.price.current(std::time::Instant::now()).await?;
        let closed = close_epoch(&self.signer, claim, PoolPrice::TaoUsdCents(cents)).await?;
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
                pool_units: closed.facts.view.pool.value().get(),
            },
        );
        let key = key_of(&claim)?;
        // The close is stored: whatever the audit does, it is planned (as burn when the audit
        // cannot run) so it is sent and settled; else every later close waits for it forever.
        let audited = self.auditor.audit(key, self.faults.force_fail_audit).await;
        let store = &self.signer.source;
        let ok = match audited {
            Ok(()) => audited_ok(store, &self.signer.auditor, key, &closed.stored.hash).await,
            Err(_) => Ok(false),
        };
        let audit = if *ok.as_ref().unwrap_or(&false) { Audit::Passed } else { Audit::NotPassed };
        self.state.plan(Planned { closed, audit })?;
        audited.and(ok.map(|_| ()))
    }
}
