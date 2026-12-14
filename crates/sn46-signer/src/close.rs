//! Closing epoch N at its end: the watermark the ledger recorded for it (under the epoch-close
//! lock, so every settlement up to it is committed, C2), the facts, the summary, its signature,
//! stored.

use sn46_chain::ChainClient;
use sn46_epoch::close::{CloseFacts, Closing, gather, stored_price};
use sn46_epoch::key_of;
use sn46_epoch::source::{EpochSource, StoredSummary};
use sn46_epoch::view::PoolPrice;
use sn46_hop::signed::{sign_summary, summary_hash};
use sn46_payout::summary::{Standing, build_summary};
use sn46_types::epoch::{EpochSummary, WeightRow};
use sn46_types::ids::EpochId;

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
