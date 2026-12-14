//! Within the epoch: the burn row owed goes first, then the plan, through the gate as the chain
//! is at that moment.

use sn46_chain::{ChainClient, ClientError, Committed, Landed, Refusal, commit_for_next_boundary};
use sn46_epoch::source::EpochSource;
use sn46_epoch::view::payout_metagraph;
use sn46_log::events::EpochEvent;
use sn46_payout::submit::{SubmitContext, check_before_submit, read_back};
use sn46_payout::summary::Standing;
use sn46_types::epoch::WeightRow;
use sn46_types::ids::{Block, Hotkey, Uid};

use super::audit::Auditor;
use super::state::{Audit, BurnWay, Planned};
use super::{Primary, now};
use crate::SignerError;
use crate::gate::{Gate, Plan, plan};
use crate::submit::{ReadBack, commit_plan, restore_burn, set_and_read_back};

/// What a write of unknown outcome left on chain.
enum Outcome {
    /// `LastUpdate` did not move: nothing landed.
    Nothing,
    /// The row sent is stored, written at this block.
    Row(Block),
    /// Something else, or the chain could not be read: assume the worst.
    Unknown,
}

const fn too_fast(e: &SignerError) -> bool {
    matches!(e, SignerError::Chain(ClientError::Refused(Refusal::TooFast)))
}

impl<C: ChainClient, S: EpochSource, A: Auditor> Primary<C, S, A> {
    /// Mode B: the burn row back first, then the plan. Mode A: a burn commit when one is due,
    /// else the plan, committed. A rate-limit refusal waits for the next tick.
    pub(super) async fn within_epoch(&mut self, commit_reveal: bool) -> Result<(), SignerError> {
        if !self.write_owed_burn(commit_reveal).await? {
            return Ok(());
        }
        if self.state.planned().is_none() {
            return Ok(());
        }
        self.reaudit_planned().await;
        // A plan is sent only in the epoch right after the one it closed: a later send would be
        // paid at another boundary than the one it is settled against. Missed, it is parked.
        let now_epoch = self.signer.chain.subnet(self.signer.config.netuid).await?.last_epoch_block;
        if self.state.planned().is_some_and(|p| now_epoch > p.closed.summary.claim_epoch.end()) {
            self.state.park();
            return Ok(());
        }
        let Some(planned) = self.state.take_plan()? else { return Ok(()) };
        match self.send(&planned, commit_reveal).await {
            Ok(commit) => {
                self.state.mark_sent(planned, commit);
                Ok(())
            }
            Err(e) => {
                self.state.keep_plan(planned);
                if too_fast(&e) { Ok(()) } else { Err(e) }
            }
        }
    }

    /// Writes the burn row owed, if any, the way the chain takes it now. False while it is still
    /// owed (the rate limit, or too late to commit): nothing else is sent before it.
    pub(super) async fn write_owed_burn(
        &mut self,
        commit_reveal: bool,
    ) -> Result<bool, SignerError> {
        let netuid = self.signer.config.netuid;
        let Some(way) = self.state.burn_owed(commit_reveal) else { return Ok(true) };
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
            (Ok(()), _) => {
                self.state.burn_written();
                Ok(true)
            }
            (Err(ClientError::Refused(Refusal::TooFast)), _)
            | (Err(ClientError::TooLateToCommit), BurnWay::Commit) => Ok(false),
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
        let plan =
            plan(&gate).map_err(|r| SignerError::Ledger(format!("burn row refused: {r}")))?;
        if let Plan::Burn { why, .. } = &plan {
            self.log
                .log(now(), &EpochEvent::CheckFailed { epoch: summary.claim_epoch, check: why });
        }
        Ok(plan)
    }

    /// After a write of unknown outcome: whether our `LastUpdate` moved past `before`, and if so
    /// whether `Weights` hold `row`.
    async fn what_landed(&self, us: Uid, before: Block, row: &WeightRow) -> Outcome {
        let netuid = self.signer.config.netuid;
        let chain = &self.signer.chain;
        match chain.last_update(netuid, us).await {
            Ok(now) if now == before => Outcome::Nothing,
            Ok(now) => match chain.weights_at(netuid, us, now).await {
                Ok(stored) if read_back(row, &stored).is_ok() => Outcome::Row(now),
                _ => Outcome::Unknown,
            },
            Err(_) => Outcome::Unknown,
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

    /// The burn row, through the P8 checks before any write: a burn UID not the owner's, or ours
    /// while we are not the subnet owner hotkey, would pay someone (as the watchdog checks its
    /// own).
    async fn burn_row(&self) -> Result<WeightRow, SignerError> {
        let netuid = self.signer.config.netuid;
        let mode = self.signer.chain.subnet(netuid).await?.mode;
        let burn = WeightRow::all_burn(mode, self.signer.config.burn_uid);
        let graph = self.graph().await?;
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
        let before = self.signer.chain.last_update(netuid, us).await?;
        let sent = set_and_read_back(&self.signer.chain, netuid, us, plan.row(), corrupt).await;
        let sent = match sent {
            Ok(sent) => sent,
            // A refusal never landed.
            Err(e @ ClientError::Refused(_)) => return Err(e.into()),
            // Anything else may have: the chain says what it holds now (release review P0: on
            // finney, assuming the worst owed a burn that took the rate limit from every retry).
            Err(e) => match self.what_landed(us, before, plan.row()).await {
                Outcome::Nothing => return Err(e.into()),
                Outcome::Row(block) => ReadBack::Matched(Landed { block }),
                Outcome::Unknown => {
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
            }
            ReadBack::Mismatch(_) => {
                self.log.log(now(), &EpochEvent::ReadBackMismatch { epoch });
                self.log.log(now(), &EpochEvent::BurnRowRestored { epoch, why: "read_back" });
                self.state.owe_burn();
            }
        }
        Ok(None)
    }
}
