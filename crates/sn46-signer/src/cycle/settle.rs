//! After the row paid: what the paying epoch credited each line (`sn46_epoch::view::credits_at`:
//! what it emitted to the line's UID as miner incentive, never the change of `TotalHotkeyAlpha`,
//! which also holds stake dividends; issue 14), settled against the claim epoch's summary (C4), the
//! rest carried, written to `validator.epoch_payouts`.

use sn46_chain::{ChainClient, ClientError};
use sn46_epoch::source::{Earlier, EpochSource, PayoutRow};
use sn46_epoch::view::{credits_at, paying_boundary};
use sn46_log::events::EpochEvent;
use sn46_payout::summary::{SettledLine, Settlement, settle_epoch};
use sn46_types::epoch::{AlphaRao, Credited};
use sn46_types::ids::{Block, EpochId, Hotkey, Uid};
use sn46_types::units::Owed;

use super::audit::Auditor;
use super::close::Closed;
use super::report::{Outcome, Step, Wait};
use super::{Primary, SETTLE_LIMIT, bounded, now};
use crate::submit::confirm_plan;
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

/// The payout line stored for one settled line of the summary. Its claim is the signed line's
/// (`settle_epoch` refuses a settlement whose claim is another), and what the credit did not
/// pay of it is carried or written off, to the unit: the ledger stores no other line
/// (`PayoutRow::accounts_for_its_claim`).
pub fn payout_row(uid: Uid, settled: &SettledLine) -> PayoutRow {
    let row = PayoutRow {
        uid,
        hotkey: settled.hotkey,
        claim: settled.carried.claim,
        credited: settled.credited,
        carried: settled.carried_forward(),
        dust_written_off: settled.written_off.map_or(Owed::ZERO, |off| off.amount),
        idle_epochs: Some(settled.idle_epochs),
    };
    debug_assert!(row.accounts_for_its_claim(), "a line the ledger would refuse");
    row
}

/// Settles `closed` against the credits of the epoch block `paid_at` and stores the payout
/// lines. The idle counts of the dust rule (P2) come from the payout lines stored for the summary
/// the close started from, which also gave it its balances: never from whatever this process
/// settled last. After a missed close the two differ (the close starts from the reference
/// validator's newer checkpoint), and the same summary would settle one way in this process and
/// another after a restart.
pub async fn settle_closed<C: ChainClient, S: EpochSource>(
    signer: &Signer<C, S>,
    closed: &Closed,
    paid_at: Block,
) -> Result<Settlement, SignerError> {
    let per_miner = credits(signer, closed, paid_at).await?;
    let credited = Credited::new(closed.summary.pay_epoch, per_miner, AlphaRao::ZERO)?;
    let idle = closed.facts.earlier.as_ref().map(Earlier::idle_before).transpose()?;
    let settlement = settle_epoch(&closed.summary, &closed.standings, &credited, idle.as_ref())?;
    let rows: Vec<PayoutRow> = closed
        .summary
        .miners
        .iter()
        .zip(&settlement.lines)
        .map(|(line, settled)| payout_row(line.uid, settled))
        .collect();
    signer.source.store_payouts(closed.stored.key, &closed.stored.hash, &rows).await?;
    settlement.debug_check(&closed.summary);
    Ok(settlement)
}

impl<C: ChainClient, S: EpochSource, A: Auditor> Primary<C, S, A> {
    /// Settles the row waiting for payment once the boundary that paid it has run. The row is
    /// kept until its payout lines are stored, so an error is retried at the next tick.
    pub(super) async fn settle_due(&mut self) -> Step {
        let Some(sent) = self.state.sent() else { return Step::default() };
        let claim = sent.closed.summary.claim_epoch;
        let outcome = match bounded(SETTLE_LIMIT, "settlement", self.settle_sent()).await {
            Ok(true) => Outcome::Done,
            Ok(false) => Outcome::Waiting(Wait::Payment),
            // The paying boundary is looked for from the claim epoch's end on.
            Err(e) => self.failure(e, Some(claim.end())).await,
        };
        Step { epoch: Some(claim), outcome }
    }

    /// Whether the sent row was settled: not while its paying boundary or its reveal is awaited.
    async fn settle_sent(&mut self) -> Result<bool, SignerError> {
        let Some(sent) = self.state.sent() else { return Ok(false) };
        let netuid = self.signer.config.netuid;
        let claim_end = sent.closed.summary.claim_epoch.end();
        let validator = self.signer.config.validator;
        let paying = paying_boundary(&self.signer.chain, netuid, claim_end, &validator).await?;
        let Some(paid_at) = paying else { return Ok(false) };
        let epoch = sent.closed.summary.claim_epoch;
        if let Some(commit) = &sent.commit
            && let Err(e) = confirm_plan(&self.signer.chain, netuid, &validator, commit).await
        {
            if e == ClientError::RevealPending {
                return Ok(false);
            }
            let detail = sn46_log::Detail::from_untrusted(&e.to_string());
            self.log.log(now(), &EpochEvent::NotLanded { epoch, detail });
        }
        let settlement = settle_closed(&self.signer, &sent.closed, paid_at).await?;
        self.log_settlement(epoch, &settlement);
        self.previous = Some(settlement);
        self.state.settled();
        Ok(true)
    }

    fn log_settlement(&self, epoch: EpochId, settlement: &Settlement) {
        for line in &settlement.lines {
            if let Some(off) = line.written_off {
                self.log.log(
                    now(),
                    &EpochEvent::DustWrittenOff {
                        epoch,
                        hotkey: line.hotkey,
                        amount: off.amount,
                        why: off.why.as_str(),
                    },
                );
            }
        }
        if let Some(permille) = settlement.excess_alarm() {
            self.log.log(now(), &EpochEvent::ExcessCredit { epoch, permille });
        }
    }
}
