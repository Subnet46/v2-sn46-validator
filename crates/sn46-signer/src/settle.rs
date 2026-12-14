//! After the row paid: what the paying epoch credited each line (`sn46_epoch::view::credits_at`:
//! what it emitted to the line's UID as miner incentive, never the change of `TotalHotkeyAlpha`,
//! which also holds stake dividends; issue 14), settled against the claim epoch's summary (C4), the
//! rest carried, written to `validator.epoch_payouts`.

use sn46_chain::ChainClient;
use sn46_epoch::source::{Earlier, EpochSource, PayoutRow};
use sn46_epoch::view::credits_at;
use sn46_payout::summary::{SettleError, Settlement, settle_epoch};
use sn46_types::epoch::{AlphaRao, Credited};
use sn46_types::ids::{Block, Hotkey};
use sn46_types::units::Owed;

use crate::close::Closed;
use crate::{Signer, SignerError};

/// What each of the summary's hotkeys was credited at the epoch block `paid_at`.
pub async fn credits<C: ChainClient, S>(
    signer: &Signer<C, S>,
    closed: &Closed,
    paid_at: Block,
) -> Result<Vec<(Hotkey, AlphaRao)>, SignerError> {
    let config = &signer.config;
    let out = credits_at(&signer.chain, config.netuid, &config.validator, &closed.summary, paid_at)
        .await?;
    debug_assert_eq!(out.len(), closed.summary.miners.len());
    Ok(out)
}

/// Settles `closed` against the credits of the epoch block `paid_at` and stores the payout
/// lines. The idle counts of the dust rule (P2) come from `previous`, the settlement before it
/// when this process made it, else from the payout lines stored for the summary the close
/// followed (a restart).
pub async fn settle_closed<C: ChainClient, S: EpochSource>(
    signer: &Signer<C, S>,
    closed: &Closed,
    paid_at: Block,
    previous: Option<&Settlement>,
) -> Result<Settlement, SignerError> {
    let per_miner = credits(signer, closed, paid_at).await?;
    let credited = Credited::new(closed.summary.pay_epoch, per_miner, AlphaRao::ZERO)
        .map_err(|_| SignerError::Ledger("credits do not form a credit list".into()))?;
    let idle = match previous.filter(|p| closed.summary.claim_epoch.follows(&p.epoch)) {
        // A settlement this process made has one line a hotkey; one that has not is no start.
        Some(settled) => Some(settled.idle_before().map_err(|_| SettleError::Previous)?),
        None => closed.facts.earlier.as_ref().map(Earlier::idle_before).transpose()?,
    };
    let settlement = settle_epoch(&closed.summary, &closed.standings, &credited, idle.as_ref())?;
    let rows: Vec<PayoutRow> = closed
        .summary
        .miners
        .iter()
        .zip(&settlement.lines)
        .map(|(line, settled)| PayoutRow {
            uid: line.uid,
            hotkey: line.hotkey,
            claim: settled.carried.claim,
            credited: settled.credited,
            carried: settled.carried_forward(),
            dust_written_off: settled.written_off.map_or(Owed::ZERO, |off| off.amount),
            idle_epochs: Some(settled.idle_epochs),
        })
        .collect();
    signer.source.store_payouts(closed.stored.key, &closed.stored.hash, &rows).await?;
    settlement.debug_check(&closed.summary);
    Ok(settlement)
}
