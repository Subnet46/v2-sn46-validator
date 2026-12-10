//! Closing epoch N at its end: the ledger watermark (taken under the epoch-close lock, so every
//! settlement up to it is committed, C2), the facts, the summary, its signature, stored.

use sn46_chain::ChainClient;
use sn46_epoch::close::{CloseFacts, Closing, gather};
use sn46_epoch::key_of;
use sn46_epoch::store::StoredSummary;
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

/// Closes `claim`, its pool valued at `price`. Run again for the same epoch (a restart), it
/// rebuilds the same summary from the recorded watermark and the stored summary's own price, and
/// refuses if another one is stored.
pub async fn close_epoch<C: ChainClient>(
    signer: &Signer<C>,
    claim: EpochId,
    price: PoolPrice,
    now_ms: u64,
) -> Result<Closed, SignerError> {
    let Signer { ledger, store, chain, config, key, .. } = signer;
    let epoch_key = key_of(&claim)?;
    let watermark = ledger.epoch_watermark().await?;
    let to_seq = store.record_watermark(epoch_key, watermark, now_ms).await?;
    debug_assert!(to_seq <= watermark, "a recorded watermark never runs ahead of the ledger");
    let price = match store.summary_at(epoch_key).await? {
        Some(kept) => PoolPrice::UnitsPerAlpha(
            EpochSummary::parse(&kept.bytes)
                .map_err(|_| SignerError::Ledger("a stored summary does not parse".into()))?
                .pool
                .units_per_alpha(),
        ),
        None => price,
    };
    let facts = gather(store, chain, config, Closing { claim, to_seq, price }).await?;
    let built = build_summary(&facts.context(), facts.miners.clone())?;
    let stored = StoredSummary {
        key: epoch_key,
        hash: summary_hash(&built.summary),
        previous: facts.previous_key.map(|_| facts.previous),
        bytes: built.summary.to_bytes(),
        signature: sign_summary(key, &built.summary).to_vec(),
    };
    store.store_summary(&stored).await?;
    let kept = store.summary_at(epoch_key).await?;
    if kept.as_ref().map(|s| s.hash) != Some(stored.hash) {
        return Err(SignerError::OtherSummaryStored);
    }
    debug_assert_eq!(built.standings.len(), built.summary.miners.len());
    Ok(Closed { facts, summary: built.summary, stored, row: built.row, standings: built.standings })
}
