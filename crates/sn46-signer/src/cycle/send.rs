//! Within the epoch: the burn row owed goes first, then the plan, through the gate as the chain
//! is at that moment.

use sn46_chain::{ChainClient, ClientError, Committed, Landed, Refusal, commit_for_next_boundary};
use sn46_epoch::source::EpochSource;
use sn46_epoch::view::payout_metagraph;
use sn46_log::Detail;
use sn46_log::events::EpochEvent;
use sn46_payout::submit::read_back;
use sn46_payout::summary::Standing;
use sn46_types::epoch::WeightRow;
use sn46_types::ids::{Block, Hotkey, Uid};

use super::audit::Auditor;
use super::report::{Outcome, Step, TickReport, Unsent, Wait};
use super::state::{Audit, BurnWay, Parked, Planned};
use super::{Primary, now};
use crate::SignerError;
use crate::burn::checked_row;
use crate::gate::{Gate, Plan, plan};
use crate::submit::{ReadBack, commit_plan, restore_burn, set_and_read_back};

/// What a write of unknown outcome left on chain.
enum Wrote {
    /// `LastUpdate` did not move: nothing landed.
    Nothing,
    /// The row sent is stored, written at this block.
    Row(Block),
    /// Something else, or the chain could not be read: assume the worst.
    Unknown,
}

/// What a send left on chain.
enum Sent {
    /// Mode B: the row, read back as sent.
    Row,
    /// Mode B: the write landed and the chain stores something else. The burn row is owed.
    Mismatch,
    /// Mode A: the commit, and whether the journal holds it as landed.
    Commit(Committed, bool),
}

const fn too_fast(e: &SignerError) -> bool {
    matches!(e, SignerError::Chain(ClientError::Refused(Refusal::TooFast)))
}

impl<C: ChainClient, S: EpochSource, A: Auditor> Primary<C, S, A> {
    /// Mode B: the burn row back first, then the plan. Mode A: a burn commit when one is due,
    /// else the plan, committed. Into `report`: the burn's step (after an earlier try this tick),
    /// the deferred audit's and the send's.
    pub(super) async fn within_epoch(&mut self, commit_reveal: bool, report: &mut TickReport) {
        self.journal_owed().await;
        let burn = self.write_owed_burn(commit_reveal).await;
        let clear = burn.outcome.clear();
        report.safety_burn = std::mem::take(&mut report.safety_burn).then(burn);
        let Some(planned) = self.state.planned() else { return };
        let epoch = Some(planned.closed.summary.claim_epoch);
        if !clear {
            // Nothing else is sent before the burn that is owed.
            report.send = Step { epoch, outcome: Outcome::Waiting(Wait::BurnFirst) };
            return;
        }
        report.reaudit = self.reaudit_planned().await;
        report.send = Step { epoch, outcome: self.send_planned(commit_reveal).await };
    }

    /// Sends the plan. A rate-limit refusal waits for the next tick.
    async fn send_planned(&mut self, commit_reveal: bool) -> Outcome {
        // A plan is sent only in the epoch right after the one it closed: a later send would be
        // paid at another boundary than the one it is settled against. Missed, it is parked.
        let now_epoch = match self.signer.chain.subnet(self.signer.config.netuid).await {
            Ok(params) => params.last_epoch_block,
            Err(e) => return self.failure(e.into(), None).await,
        };
        if self.state.planned().is_some_and(|p| now_epoch > p.closed.summary.claim_epoch.end()) {
            return match self.state.park() {
                Some(parked) => self.unsent(parked, Unsent::TooLate),
                // Parked once the row before it is settled, and said then.
                None => Outcome::NotDue,
            };
        }
        let planned = match self.state.take_plan() {
            Ok(Some(planned)) => planned,
            Ok(None) => return Outcome::NotDue,
            Err(illegal) => return Outcome::failed(illegal.into()),
        };
        match self.send(&planned, commit_reveal).await {
            Ok(Sent::Row) => {
                self.state.mark_sent(planned, None);
                Outcome::Done
            }
            Ok(Sent::Commit(commit, journalled)) => {
                self.state.mark_sent(planned, Some(commit));
                if journalled {
                    self.state.journalled();
                }
                Outcome::Done
            }
            Ok(Sent::Mismatch) => {
                // The write landed, so the row is kept for its settlement (the chain says what
                // was paid), but the send did not do what it was for: it failed.
                self.state.mark_sent(planned, None);
                Outcome::failed(SignerError::ReadBackMismatch)
            }
            Err(e) => {
                self.state.keep_plan(planned);
                if too_fast(&e) {
                    Outcome::Waiting(Wait::RateLimit)
                } else {
                    self.failure(e, None).await
                }
            }
        }
    }

    /// A closed row that is never sent: said as `SendFailed` (no row of its own pays at the
    /// boundary after it; its claims carry), and its send step.
    pub(super) fn unsent(&self, parked: Parked, why: Unsent) -> Outcome {
        let detail = match (why, parked.audit) {
            (Unsent::TooLate, Audit::Passed) => {
                "closed and audited after its send window: the chain is past the boundary after \
                 its epoch, so its row is not sent and its claims carry"
            }
            (Unsent::TooLate, Audit::NotPassed | Audit::Deferred) => {
                "closed after its send window with no signed ok: the burn row it stood for is not \
                 sent for it, and its claims carry"
            }
            (Unsent::NotReplanned, _) => {
                "a start found its row closed and no landed commit of it in the journal: mode A \
                 plans no row again, the burn row goes and its claims carry"
            }
        };
        let (epoch, detail) = (parked.epoch, Detail::from_untrusted(detail));
        self.log.log(now(), &EpochEvent::SendFailed { epoch, why: why.as_str(), detail });
        Outcome::Unsent(why)
    }

    /// Writes the burn row owed, if any, the way the chain takes it now. It waits on the rate
    /// limit, or when it is too late to commit: nothing else is sent before it.
    pub(super) async fn write_owed_burn(&mut self, commit_reveal: bool) -> Step {
        let Some(way) = self.state.burn_owed(commit_reveal) else { return Step::default() };
        let outcome = match self.write_burn(way).await {
            Ok(None) => {
                self.state.burn_written();
                if let Some(epoch) = self.restoring.take() {
                    let restored = EpochEvent::BurnRowRestored { epoch, why: "read_back" };
                    self.log.log(now(), &restored);
                }
                Outcome::Done
            }
            Ok(Some(wait)) => Outcome::Waiting(wait),
            Err(e) => self.failure(e, None).await,
        };
        Step { epoch: self.epoch, outcome }
    }

    /// The burn row on chain `way`, or what the write waits for.
    async fn write_burn(&self, way: BurnWay) -> Result<Option<Wait>, SignerError> {
        let netuid = self.signer.config.netuid;
        // The P8 checks of an owed burn see the chain as it is now, not as the tick began:
        // settling and closing may have taken minutes (Codex wave-1 pass 2).
        self.forget_graph();
        let burn = self.burn_row().await?;
        let written = match way {
            BurnWay::Set => {
                let us = self.our_uid().await?;
                // Only a burn positively read back is skipped: an unreadable row is written over.
                // Already written this epoch (a write whose outcome was unknown, or the
                // watchdog's): another would only take the rate limit from the plan.
                if self.burn_stands(us, &burn).await.unwrap_or(false) {
                    Ok(())
                } else {
                    restore_burn(&self.signer.chain, netuid, us, &burn).await.map(|_| ())
                }
            }
            BurnWay::Commit => {
                commit_for_next_boundary(&self.signer.chain, netuid, &burn).await.map(|_| ())
            }
        };
        match (written, way) {
            (Ok(()), _) => Ok(None),
            (Err(ClientError::Refused(Refusal::TooFast)), _) => Ok(Some(Wait::RateLimit)),
            (Err(ClientError::TooLateToCommit), BurnWay::Commit) => Ok(Some(Wait::TooLateToCommit)),
            (Err(e), _) => Err(e.into()),
        }
    }

    /// The gate, run right before a send with the chain as it is now.
    async fn plan_now(&self, planned: &Planned) -> Result<Plan, SignerError> {
        let netuid = self.signer.config.netuid;
        let params = self.signer.chain.subnet(netuid).await?;
        // Read afresh, not from the tick's cache: a UID recycled during the slow settlement, close
        // or audit of this tick must be seen by the gate (Codex wave-1 review).
        self.forget_graph();
        let graph = self.graph().await?;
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
            audited_ok: planned.audit == Audit::Passed,
            mode: params.mode,
            commit_reveal: params.commit_reveal,
            burn_uid: self.signer.config.burn_uid,
            metagraph: &metagraph,
            chain: &graph,
            ours: self.signer.hotkey,
            payees: &payees,
        };
        let plan = plan(&gate)?;
        if let Plan::Burn { why, .. } = &plan {
            self.log
                .log(now(), &EpochEvent::CheckFailed { epoch: summary.claim_epoch, check: why });
        }
        Ok(plan)
    }

    /// After a write of unknown outcome: whether our `LastUpdate` moved past `before`, and if so
    /// whether `Weights` hold `row`.
    async fn what_landed(&self, us: Uid, before: Block, row: &WeightRow) -> Wrote {
        let netuid = self.signer.config.netuid;
        let chain = &self.signer.chain;
        match chain.last_update(netuid, us).await {
            Ok(now) if now == before => Wrote::Nothing,
            Ok(now) => match chain.weights_at(netuid, us, now).await {
                Ok(stored) if read_back(row, &stored).is_ok() => Wrote::Row(now),
                _ => Wrote::Unknown,
            },
            Err(_) => Wrote::Unknown,
        }
    }

    /// Mode B: whether the burn row is stored and was written in this epoch.
    async fn burn_stands(&self, us: Uid, burn: &WeightRow) -> Result<bool, SignerError> {
        let netuid = self.signer.config.netuid;
        let chain = &self.signer.chain;
        let this_epoch = chain.subnet(netuid).await?.last_epoch_block;
        let last = chain.last_update(netuid, us).await?;
        if last < this_epoch {
            return Ok(false);
        }
        Ok(read_back(burn, &chain.weights_at(netuid, us, last).await?).is_ok())
    }

    /// The burn row as the chain's mode and metagraph take it now, or nothing.
    pub(super) async fn burn_row(&self) -> Result<WeightRow, SignerError> {
        let netuid = self.signer.config.netuid;
        let mode = self.signer.chain.subnet(netuid).await?.mode;
        let graph = self.graph().await?;
        Ok(checked_row(mode, self.signer.config.burn_uid, &graph, &self.signer.hotkey)?)
    }

    async fn send(&mut self, planned: &Planned, commit_reveal: bool) -> Result<Sent, SignerError> {
        let plan = self.plan_now(planned).await?;
        if commit_reveal {
            let committed =
                commit_plan(&self.signer.chain, self.signer.config.netuid, &plan).await?;
            let journalled = self.journal(planned.closed.stored.key, &committed).await;
            return Ok(Sent::Commit(committed, journalled));
        }
        let netuid = self.signer.config.netuid;
        let us = self.our_uid().await?;
        let corrupt = self.faults.corrupt_readback;
        let epoch = planned.closed.summary.claim_epoch;
        let before = self.signer.chain.last_update(netuid, us).await?;
        let sent = set_and_read_back(&self.signer.chain, netuid, us, plan.row(), corrupt).await;
        let sent = match sent {
            Ok(sent) => sent,
            // A refusal never landed.
            Err(e @ ClientError::Refused(_)) => return Err(e.into()),
            // Anything else may have: the chain says what it holds now (release review P0: on
            // finney, assuming the worst owed a burn that took the rate limit from every retry).
            Err(e) => match self.what_landed(us, before, plan.row()).await {
                Wrote::Nothing => return Err(e.into()),
                Wrote::Row(block) => ReadBack::Matched(Landed { block }),
                Wrote::Unknown => {
                    self.state.owe_burn();
                    return Err(e.into());
                }
            },
        };
        match sent {
            ReadBack::Matched(landed) => {
                let row = plan.row();
                let payees = u32::try_from(row.entries().len()).unwrap_or(u32::MAX);
                let burn_weight = row.burn().1;
                let event =
                    EpochEvent::WeightsSet { epoch, block: landed.block, payees, burn_weight };
                self.log.log(now(), &event);
                Ok(Sent::Row)
            }
            ReadBack::Mismatch(_) => {
                self.log.log(now(), &EpochEvent::ReadBackMismatch { epoch });
                // The burn row is owed, not back yet: it waits for the rate limit this write
                // just took, and it is said to be restored when it is.
                self.restoring = Some(epoch);
                self.state.owe_burn();
                Ok(Sent::Mismatch)
            }
        }
    }
}
