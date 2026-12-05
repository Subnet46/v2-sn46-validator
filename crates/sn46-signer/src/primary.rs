//! The primary signer's loop, one `tick` every few seconds:
//!
//! 1. after a start, recover: a stored summary not yet settled is rebuilt and waits for its
//!    settlement. Mode B keeps its row when the chain shows we set it in the epoch that pays it
//!    (`sent_row_stands`); anything else owes the burn row first;
//! 2. a row waiting for its payment is settled at the boundary that actually paid it, against what
//!    the chain credited there; it is kept until its payout lines are stored;
//! 3. at a boundary, close the epoch that ended, have it audited, and keep the plan; any failure of
//!    the close or the audit falls back to the burn row (fail closed);
//! 4. within the epoch, mode B puts the burn row back first (C5) and then sets the plan; mode A
//!    commits it. The gate runs again right before every send.

use std::sync::Arc;

use sn46_chain::{ChainClient, ClientError, Committed, Refusal, commit_for_next_boundary};
use sn46_epoch::view::{paying_boundary, payout_metagraph};
use sn46_epoch::{epoch_between, key_of};
use sn46_log::events::EpochEvent;
use sn46_log::sink::Logger;
use sn46_payout::submit::{SubmitContext, check_before_submit, read_back};
use sn46_payout::summary::{Settlement, Standing};
use sn46_types::epoch::{EpochSummary, WeightRow};
use sn46_types::ids::{Block, EpochId, Hotkey, Uid, UnixMillis};

use crate::audit::{Auditor, audited_ok};
use crate::close::{Closed, close_epoch};
use crate::gate::{Gate, Plan, plan};
use crate::settle::settle_closed;
use crate::submit::{ReadBack, commit_plan, confirm_plan, restore_burn, set_and_read_back};
use crate::{Signer, SignerError};

/// Fault injection, dev builds only (X11).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Faults {
    pub force_fail_audit: bool,
    pub corrupt_readback: bool,
}

/// A closed epoch waiting to be sent, with its audit's outcome.
#[derive(Debug)]
struct Planned {
    closed: Closed,
    audited_ok: bool,
}

/// A row sent (or, after a restart, maybe sent), waiting for the boundary that pays it.
#[derive(Debug)]
struct Sent {
    closed: Closed,
    commit: Option<Committed>,
}

/// The primary's state between ticks.
#[derive(Debug)]
pub struct Primary<C, A> {
    pub signer: Signer<C>,
    pub auditor: A,
    pub faults: Faults,
    log: Arc<Logger>,
    last_epoch: Option<Block>,
    recovered: bool,
    planned: Option<Planned>,
    sent: Option<Sent>,
    previous: Option<Settlement>,
    /// Mode B: the burn row must go back before anything else.
    burn_due: bool,
    /// Mode A: the burn row must be committed (a close or audit failed).
    burn_commit_due: bool,
}

/// The burn writes owed, `(set, commit)`, under the chain's current commit-reveal setting: one
/// owed burn is written the way the chain takes it now.
pub const fn burn_owed(set: bool, commit: bool, commit_reveal: bool) -> (bool, bool) {
    let owed = set || commit;
    (owed && !commit_reveal, owed && commit_reveal)
}

fn now() -> UnixMillis {
    let since =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    UnixMillis::new(u64::try_from(since.as_millis()).unwrap_or(u64::MAX))
}

const fn too_fast(e: &SignerError) -> bool {
    matches!(e, SignerError::Chain(ClientError::Refused(Refusal::TooFast)))
}

impl<C: ChainClient, A: Auditor> Primary<C, A> {
    pub fn new(signer: Signer<C>, auditor: A, faults: Faults, log: Arc<Logger>) -> Self {
        Self {
            signer,
            auditor,
            faults,
            log,
            last_epoch: None,
            recovered: false,
            planned: None,
            sent: None,
            previous: None,
            burn_due: false,
            burn_commit_due: false,
        }
    }

    /// The settlement of the last paid epoch, if any.
    pub const fn last_settlement(&self) -> Option<&Settlement> {
        self.previous.as_ref()
    }

    /// One step. Safe to call often; returns the first error after doing all it could.
    pub async fn tick(&mut self) -> Result<(), SignerError> {
        let netuid = self.signer.config.netuid;
        let params = self.signer.chain.subnet(netuid).await?;
        if !self.recovered {
            if let Err(e) = self.recover(params.commit_reveal).await {
                // The safety burn does not wait for the database: write it, then report.
                (self.burn_due, self.burn_commit_due) =
                    burn_owed(true, false, params.commit_reveal);
                let _ = self.within_epoch(params.commit_reveal).await;
                return Err(e);
            }
            self.recovered = true;
        }
        let settled = self.settle_due().await;
        let epoch = params.last_epoch_block;
        let mut closed = Ok(());
        match self.last_epoch {
            None => self.last_epoch = Some(epoch),
            Some(seen) if epoch > seen => {
                self.last_epoch = Some(epoch);
                self.burn_due |= !params.commit_reveal;
                self.park_unsent();
                // Mode B: the burn row goes back before the slow close and audit, so the last
                // real row does not pay again meanwhile.
                let _ = self.write_owed_burn(params.commit_reveal).await;
                closed = self.close_and_plan(seen, epoch).await;
                if closed.is_err() {
                    // A summary stored before the failure is taken up for settlement.
                    let _ = self.adopt_unsettled().await;
                    // Fail closed: a stored close stays planned as burn (to be settled), and the
                    // burn row goes (signer Codex pass 1).
                    self.burn_due |= !params.commit_reveal;
                    self.burn_commit_due |= params.commit_reveal;
                }
            }
            Some(_) => {}
        }
        let sent = self.within_epoch(params.commit_reveal).await;
        settled.and(closed).and(sent)
    }

    /// After a start: the latest summary, if stored but not settled, waits for its settlement.
    /// The burn row goes first unless, in mode B, that summary's row still stands as sent.
    async fn recover(&mut self, commit_reveal: bool) -> Result<(), SignerError> {
        self.adopt_unsettled().await?;
        let stands = !commit_reveal && self.sent_row_stands().await?;
        self.burn_due = !commit_reveal && !stands;
        self.burn_commit_due = commit_reveal;
        Ok(())
    }

    /// Mode B, at a start: whether the row of the summary waiting for its payment is on chain as
    /// we set it in the epoch that pays it. The record of the send is durable without a file: the
    /// summary, stored and signed before any send, fixes the row (rebuilt, its hash checked), and
    /// the chain's `LastUpdate` for our UID is the block it landed at. Kept only when that block
    /// is after the claim epoch's boundary, no boundary has run since (it has not paid yet), and
    /// `Weights` equal the row; a row left from an earlier epoch or a burn, or a boundary passed
    /// while we were down, owes the burn row as before.
    async fn sent_row_stands(&self) -> Result<bool, SignerError> {
        let Some(sent) = &self.sent else { return Ok(false) };
        let netuid = self.signer.config.netuid;
        let claim_end = sent.closed.summary.claim_epoch.end();
        if self.signer.chain.subnet(netuid).await?.last_epoch_block != claim_end {
            return Ok(false);
        }
        let us = self.our_uid().await?;
        if self.signer.chain.last_update(netuid, us).await? <= claim_end {
            return Ok(false);
        }
        let stored = self.signer.chain.weights(netuid, us).await?;
        Ok(read_back(&sent.closed.row, &stored).is_ok())
    }

    /// The latest stored summary, when nonempty, unsettled and held neither as sent nor as
    /// planned, waits for its settlement as sent without a commit: at a start, and after a close
    /// that stored its summary but failed after (else every later close waits for it forever).
    async fn adopt_unsettled(&mut self) -> Result<(), SignerError> {
        if self.sent.is_some() || self.planned.is_some() {
            return Ok(());
        }
        let store = &self.signer.store;
        if let Some(latest) = store.summary_before(i64::MAX).await? {
            let summary = EpochSummary::parse(&latest.bytes)
                .map_err(|_| SignerError::Ledger("a stored summary does not parse".into()))?;
            if !summary.miners.is_empty() && !store.settled(latest.key).await? {
                let closed = close_epoch(&self.signer, summary.claim_epoch, now().get()).await?;
                if closed.stored.hash != latest.hash {
                    return Err(SignerError::OtherSummaryStored);
                }
                self.sent = Some(Sent { closed, commit: None });
            }
        }
        Ok(())
    }

    /// Settles the row waiting for payment once the boundary that paid it has run. The row is
    /// kept until its payout lines are stored, so an error is retried at the next tick.
    async fn settle_due(&mut self) -> Result<(), SignerError> {
        let Some(sent) = &self.sent else { return Ok(()) };
        let netuid = self.signer.config.netuid;
        let claim_end = sent.closed.summary.claim_epoch.end();
        let validator = self.signer.config.validator;
        let paying = paying_boundary(&self.signer.chain, netuid, claim_end, &validator).await?;
        let Some(paid_at) = paying else { return Ok(()) };
        let epoch = sent.closed.summary.claim_epoch;
        if let Some(commit) = &sent.commit
            && let Err(e) = confirm_plan(&self.signer.chain, netuid, &validator, commit).await
        {
            if e == ClientError::RevealPending {
                return Ok(());
            }
            let detail = sn46_log::Detail::from_untrusted(&e.to_string());
            self.log.log(now(), &EpochEvent::NotLanded { epoch, detail });
        }
        let previous = self.previous.as_ref();
        let settlement = settle_closed(&self.signer, &sent.closed, paid_at, previous).await?;
        self.log_settlement(epoch, &settlement);
        self.previous = Some(settlement);
        self.sent = None;
        Ok(())
    }

    async fn close_and_plan(&mut self, previous: Block, epoch: Block) -> Result<(), SignerError> {
        let config = self.signer.config;
        let claim = epoch_between(config.network, config.netuid, previous, epoch)
            .ok_or(SignerError::Ledger("an epoch of no blocks".into()))?;
        let closed = close_epoch(&self.signer, claim, now().get()).await?;
        let total =
            closed.summary.miners.iter().fold(sn46_types::units::Owed::ZERO, |sum, l| {
                sum.checked_add(l.claim).unwrap_or(sum)
            });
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
        let store = &self.signer.store;
        let ok = match audited {
            Ok(()) => audited_ok(store, &self.signer.auditor, key, &closed.stored.hash).await,
            Err(_) => Ok(false),
        };
        self.planned = Some(Planned { closed, audited_ok: *ok.as_ref().unwrap_or(&false) });
        audited.and(ok.map(|_| ()))
    }

    /// At a boundary, a close planned but never sent (its sends kept failing) is kept for its
    /// settlement as if sent without a commit: its stored summary must be settled before any later
    /// close. Its row is not sent late; the burn row covers the epoch.
    /// While an earlier sent close still waits for its payment, this one stays planned.
    fn park_unsent(&mut self) {
        if self.sent.is_none()
            && let Some(planned) = self.planned.take()
        {
            self.sent = Some(Sent { closed: planned.closed, commit: None });
        }
    }

    /// The gate, run right before a send with the chain as it is now.
    async fn plan_now(&self, planned: &Planned) -> Result<Plan, SignerError> {
        let netuid = self.signer.config.netuid;
        let params = self.signer.chain.subnet(netuid).await?;
        let graph = self.signer.chain.metagraph(netuid).await?;
        let metagraph = payout_metagraph(&graph)?;
        let summary = &planned.closed.summary;
        let payees: Vec<(Uid, Hotkey)> = summary
            .miners
            .iter()
            .zip(&planned.closed.standings)
            .filter(|(_, standing)| **standing == Standing::Payable)
            .map(|(line, _)| (line.uid, line.hotkey))
            .collect();
        let gate = Gate {
            row: &planned.closed.row,
            audited_ok: planned.audited_ok,
            mode: params.mode,
            commit_reveal: params.commit_reveal,
            burn_uid: self.signer.config.burn_uid,
            metagraph: &metagraph,
            chain: &graph,
            ours: self.signer.hotkey,
            payees: &payees,
        };
        let plan =
            plan(&gate).map_err(|r| SignerError::Ledger(format!("burn row refused: {r}")))?;
        if let Plan::Burn { why, .. } = &plan {
            self.log
                .log(now(), &EpochEvent::CheckFailed { epoch: summary.claim_epoch, check: why });
        }
        Ok(plan)
    }

    async fn our_uid(&self) -> Result<Uid, SignerError> {
        let graph = self.signer.chain.metagraph(self.signer.config.netuid).await?;
        graph.uid_of(&self.signer.hotkey).ok_or(SignerError::Chain(ClientError::NoNeuron))
    }

    /// The burn row, through the P8 checks before any write: a burn UID not the owner's, or ours
    /// while we are not the subnet owner hotkey, would pay someone (as the watchdog checks its
    /// own).
    async fn burn_row(&self) -> Result<WeightRow, SignerError> {
        let netuid = self.signer.config.netuid;
        let mode = self.signer.chain.subnet(netuid).await?.mode;
        let burn = WeightRow::all_burn(mode, self.signer.config.burn_uid);
        let graph = self.signer.chain.metagraph(netuid).await?;
        let us =
            graph.uid_of(&self.signer.hotkey).ok_or(SignerError::Chain(ClientError::NoNeuron))?;
        let metagraph = payout_metagraph(&graph)?;
        let context = SubmitContext {
            submitter: us,
            submitter_is_owner_hotkey: graph.is_owner_hotkey(&self.signer.hotkey),
            mode,
            metagraph: &metagraph,
        };
        check_before_submit(&burn, &context)
            .map_err(|r| SignerError::Ledger(format!("burn row refused by the P8 checks: {r}")))?;
        Ok(burn)
    }

    /// Mode B: the burn row back first, then the plan. Mode A: a burn commit when one is due,
    /// else the plan, committed. A rate-limit refusal waits for the next tick.
    async fn within_epoch(&mut self, commit_reveal: bool) -> Result<(), SignerError> {
        if !self.write_owed_burn(commit_reveal).await? {
            return Ok(());
        }
        if self.planned.is_none() {
            return Ok(());
        }
        // A plan is sent only in the epoch right after the one it closed: a later send would be
        // paid at another boundary than the one it is settled against. Missed, it is parked.
        let now_epoch = self.signer.chain.subnet(self.signer.config.netuid).await?.last_epoch_block;
        let Some(planned) = self.planned.take() else { return Ok(()) };
        if now_epoch > planned.closed.summary.claim_epoch.end() {
            self.planned = Some(planned);
            self.park_unsent();
            return Ok(());
        }
        let sent = self.send(&planned, commit_reveal).await;
        match sent {
            Ok(commit) => {
                self.sent = Some(Sent { closed: planned.closed, commit });
                Ok(())
            }
            Err(e) => {
                self.planned = Some(planned);
                if too_fast(&e) { Ok(()) } else { Err(e) }
            }
        }
    }

    /// Writes the burn row owed, if any, the way the chain takes it now. False while it is still
    /// owed (the rate limit, or too late to commit): nothing else is sent before it.
    async fn write_owed_burn(&mut self, commit_reveal: bool) -> Result<bool, SignerError> {
        let netuid = self.signer.config.netuid;
        // A burn owed follows the chain's mode now: commit-reveal switched off while a burn
        // commit was due is set instead (a commit would be refused forever), and the reverse.
        (self.burn_due, self.burn_commit_due) =
            burn_owed(self.burn_due, self.burn_commit_due, commit_reveal);
        if self.burn_due {
            let burn = self.burn_row().await?;
            match restore_burn(&self.signer.chain, netuid, self.our_uid().await?, &burn).await {
                Ok(_) => self.burn_due = false,
                Err(ClientError::Refused(Refusal::TooFast)) => return Ok(false),
                Err(e) => return Err(e.into()),
            }
        }
        if self.burn_commit_due {
            let burn = self.burn_row().await?;
            match commit_for_next_boundary(&self.signer.chain, netuid, &burn).await {
                Ok(_) => self.burn_commit_due = false,
                Err(ClientError::Refused(Refusal::TooFast) | ClientError::TooLateToCommit) => {
                    return Ok(false);
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(true)
    }

    async fn send(
        &mut self,
        planned: &Planned,
        commit_reveal: bool,
    ) -> Result<Option<Committed>, SignerError> {
        let plan = self.plan_now(planned).await?;
        if commit_reveal {
            return Ok(Some(
                commit_plan(&self.signer.chain, self.signer.config.netuid, &plan).await?,
            ));
        }
        let netuid = self.signer.config.netuid;
        let us = self.our_uid().await?;
        let corrupt = self.faults.corrupt_readback;
        let epoch = planned.closed.summary.claim_epoch;
        let sent = set_and_read_back(&self.signer.chain, netuid, us, plan.row(), corrupt).await;
        // A row that may have landed but could not be read back is unconfirmed: burn goes back
        // before the plan is tried again.
        let sent = match sent {
            Ok(sent) => sent,
            Err(e) => {
                // A refusal never landed; anything else may have.
                self.burn_due |= !matches!(e, ClientError::Refused(_));
                return Err(e.into());
            }
        };
        match sent {
            ReadBack::Matched(landed) => {
                let row = plan.row();
                let payees = u32::try_from(row.entries().len()).unwrap_or(u32::MAX);
                let burn_weight = row.burn().1;
                let event =
                    EpochEvent::WeightsSet { epoch, block: landed.block, payees, burn_weight };
                self.log.log(now(), &event);
            }
            ReadBack::Mismatch(_) => {
                self.log.log(now(), &EpochEvent::ReadBackMismatch { epoch });
                self.log.log(now(), &EpochEvent::BurnRowRestored { epoch, why: "read_back" });
                self.burn_due = true;
            }
        }
        Ok(None)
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
