//! After the row paid: what the chain credited each line's hotkey across the epoch block that
//! ended the pay epoch (the change of `TotalHotkeyAlpha`, experiment B), settled against the
//! claim epoch's summary (C4), the rest carried, written to `validator.epoch_payouts`.

use sn46_chain::ChainClient;
use sn46_epoch::store::PayoutRow;
use sn46_payout::summary::{Settlement, settle_epoch};
use sn46_types::epoch::{AlphaRao, Credited};
use sn46_types::ids::{Block, Hotkey};
use sn46_types::units::Owed;

use crate::close::Closed;
use crate::{Signer, SignerError};

/// What each of the summary's hotkeys was credited at the epoch block `paid_at`.
pub async fn credits<C: ChainClient>(
    signer: &Signer<C>,
    closed: &Closed,
    paid_at: Block,
) -> Result<Vec<(Hotkey, AlphaRao)>, SignerError> {
    let before = Block::new(paid_at.get().saturating_sub(1));
    let netuid = signer.config.netuid;
    let mut out = Vec::with_capacity(closed.summary.miners.len());
    for line in &closed.summary.miners {
        let after = signer.chain.hotkey_alpha_at(netuid, &line.hotkey, paid_at).await?;
        let earlier = signer.chain.hotkey_alpha_at(netuid, &line.hotkey, before).await?;
        out.push((line.hotkey, AlphaRao::new(after.saturating_sub(earlier))));
    }
    debug_assert_eq!(out.len(), closed.summary.miners.len());
    Ok(out)
}

/// Settles `closed` against the credits of the epoch block `paid_at` and stores the payout
/// lines. `previous` is the settlement before it, for the idle counts of the dust rule (P2).
pub async fn settle_closed<C: ChainClient>(
    signer: &Signer<C>,
    closed: &Closed,
    paid_at: Block,
    previous: Option<&Settlement>,
) -> Result<Settlement, SignerError> {
    let per_miner = credits(signer, closed, paid_at).await?;
    let credited = Credited::new(closed.summary.pay_epoch, per_miner, AlphaRao::ZERO)
        .map_err(|_| SignerError::Ledger("credits do not form a credit list".into()))?;
    let previous = previous.filter(|p| closed.summary.claim_epoch.follows(&p.epoch));
    let settlement = settle_epoch(&closed.summary, &closed.standings, &credited, previous)?;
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
        })
        .collect();
    signer.store.store_payouts(closed.stored.key, &closed.stored.hash, &rows).await?;
    settlement.debug_check(&closed.summary);
    Ok(settlement)
}
