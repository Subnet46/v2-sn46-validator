//! The primary signer's close cycle, one `tick` every few seconds:
//!
//! 1. after a start, recover ([`recover`]): a stored summary not yet settled is rebuilt (one the
//!    ledger's migration seeded, from before work sets, is read from its bytes) and waits for its
//!    settlement. Mode B keeps its row when the chain shows we set it in the epoch that pays it,
//!    mode A its commit when the ledger's journal shows it landed in that epoch; anything else owes
//!    the burn row first;
//! 2. a row waiting for its payment is settled at the boundary that actually paid it, against what
//!    the chain credited there ([`settle`]); it is kept until its payout lines are stored;
//! 3. at a boundary, close the epoch that ended ([`close`]), have it audited ([`audit`]), and keep
//!    the plan; any failure of the close or the audit falls back to the burn row (fail closed);
//! 4. within the epoch, mode B puts the burn row back first (C5) and then sets the plan; mode A
//!    commits it ([`send`]). The gate runs again right before every send.
//!
//! What is held between ticks, and the moves between its parts, is [`state`]. What a tick did,
//! operation by operation, is its [`report`]: no operation's error hides another's.

pub mod audit;
pub mod close;
pub mod recover;
pub mod report;
mod send;
pub mod settle;
pub mod state;

use std::sync::Arc;

use sn46_audit::price::QuoteCache;
use sn46_chain::live::RECENT_BLOCKS;
use sn46_chain::{ChainClient, ClientError, Metagraph, SubnetParams};
use sn46_epoch::epoch_between;
use sn46_epoch::source::EpochSource;
use sn46_log::sink::Logger;
use sn46_payout::summary::Settlement;
use sn46_types::ids::{Block, EpochId, Uid, UnixMillis};

use self::audit::Auditor;
use self::report::{Failure, Outcome, Step, TickReport, Unsent};
use self::state::{Illegal, Parked, Recovery, Seen, State};
use crate::{Signer, SignerError};

/// Fault injection, dev builds only (X11).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Faults {
    pub force_fail_audit: bool,
    pub corrupt_readback: bool,
}

/// The primary: the signer, its auditor, and the cycle's state between ticks.
#[derive(Debug)]
pub struct Primary<C, S, A> {
    pub signer: Signer<C, S>,
    pub auditor: A,
    pub faults: Faults,
    /// The TAO/USD quote a fresh close values its pool at.
    pub price: QuoteCache,
    log: Arc<Logger>,
    state: State,
    /// The claim epoch that ended at the chain's last boundary: the one this epoch's row pays,
    /// and the one an operation with no epoch of its own is reported under.
    epoch: Option<EpochId>,
    /// The chain's last epoch block and tempo as the last tick read them.
    shape: Option<(Block, u16)>,
    /// The settlement of the last paid epoch this process made.
    previous: Option<Settlement>,
    /// The metagraph read once per tick (a full read is ~30 s on the finney entrypoint).
    graph: std::sync::Mutex<Option<Metagraph>>,
    /// The epoch whose row read back as another one, until the burn row owed for it is on
    /// chain: only then is it said to be restored.
    restoring: Option<EpochId>,
    /// A row a start found unsent whose reveal window had not ended (its commit, if any, may
    /// still reveal), with the row a reveal would store: decided at a later tick.
    undecided: Option<(Parked, Vec<(Uid, u16)>)>,
}

/// The longest settlement a tick waits for: a hung database or node must not hold the loop.
const SETTLE_LIMIT: std::time::Duration = std::time::Duration::from_secs(300);
/// The longest close and audit a tick waits for.
const CLOSE_LIMIT: std::time::Duration = std::time::Duration::from_secs(600);

/// `future`, or `TimedOut` naming `what` once `limit` has passed.
async fn bounded<T>(
    limit: std::time::Duration,
    what: &'static str,
    future: impl std::future::Future<Output = Result<T, SignerError>>,
) -> Result<T, SignerError> {
    tokio::time::timeout(limit, future).await.unwrap_or(Err(SignerError::TimedOut { what }))
}

fn now() -> UnixMillis {
    let since =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    UnixMillis::new(u64::try_from(since.as_millis()).unwrap_or(u64::MAX))
}

impl<C: ChainClient, S: EpochSource, A: Auditor> Primary<C, S, A> {
    pub fn new(
        signer: Signer<C, S>,
        auditor: A,
        faults: Faults,
        price: QuoteCache,
        log: Arc<Logger>,
    ) -> Self {
        Self {
            signer,
            auditor,
            faults,
            price,
            log,
            state: State::new(),
            epoch: None,
            shape: None,
            previous: None,
            graph: std::sync::Mutex::new(None),
            restoring: None,
            undecided: None,
        }
    }

    /// The settlement of the last paid epoch, if any.
    pub const fn last_settlement(&self) -> Option<&Settlement> {
        self.previous.as_ref()
    }

    /// What the cycle holds now.
    pub const fn state(&self) -> &State {
        &self.state
    }

    /// The chain's last epoch block and tempo as the last tick read them: with the head, how
    /// near the next boundary is (the updater's report).
    pub const fn epoch_shape(&self) -> Option<(Block, u16)> {
        self.shape
    }

    /// One step. Safe to call often. Every operation is tried that an earlier one's outcome
    /// does not rule out, and each is in the report with its own outcome.
    pub async fn tick(&mut self) -> TickReport {
        self.forget_graph();
        let mut report = TickReport::default();
        let params = match self.read_subnet().await {
            Ok(params) => params,
            Err(e) => {
                report.subnet = Step { epoch: self.epoch, outcome: Outcome::failed(e) };
                return report;
            }
        };
        report.subnet = Step { epoch: self.epoch, outcome: Outcome::Done };
        if self.state.recovery() == Recovery::Owed {
            // Bounded: a stalled database must not keep the safety burn below from running.
            let recovered = bounded(SETTLE_LIMIT, "recovery", self.recover(params.commit_reveal));
            let send = match recovered.await {
                Ok(send) => send,
                Err(e) => {
                    // The safety burn does not wait for the database: write it, then say what the
                    // recovery was about (that asks the ledger and the node once more).
                    self.state.owe_burn();
                    self.within_epoch(params.commit_reveal, &mut report).await;
                    report.recovery = self.recovery_failed(e).await;
                    return report;
                }
            };
            report.recovery = Step { epoch: self.epoch, outcome: Outcome::Done };
            report.send = send;
        }
        if let Err(illegal) = self.after_recovery(&params, &mut report).await {
            report.close = Step { epoch: self.epoch, outcome: Outcome::failed(illegal.into()) };
        }
        report
    }

    /// The subnet's parameters, and on a new boundary the epoch that ended there. That epoch
    /// only names the tick's report, and its start is read a block before the boundary: late in
    /// an epoch a node without an archive no longer holds that block. The tick goes on without
    /// the name then (the recovery and the safety burn need the head only), and asks again.
    async fn read_subnet(&mut self) -> Result<SubnetParams, SignerError> {
        let config = self.signer.config;
        let params = self.signer.chain.subnet(config.netuid).await?;
        let end = params.last_epoch_block;
        self.shape = Some((end, params.tempo));
        if self.epoch.is_none_or(|epoch| epoch.end() != end) {
            let before = Block::new(end.get().saturating_sub(1));
            let previous = self.signer.chain.last_epoch_at(config.netuid, before).await.ok();
            self.epoch = previous
                .and_then(|previous| epoch_between(config.network, config.netuid, previous, end));
        }
        Ok(params)
    }

    /// The tick once the recovery is done: the boundary, the settlement, the close, the sends.
    async fn after_recovery(
        &mut self,
        params: &SubnetParams,
        report: &mut TickReport,
    ) -> Result<(), Illegal> {
        let boundary = params.last_epoch_block;
        if matches!(self.state.see(boundary)?, Seen::Crossed { .. }) {
            // Mode B: the burn row goes back before anything slow (settling, the close and its
            // audit), so the last real row does not pay again meanwhile.
            if !params.commit_reveal {
                self.state.owe_burn();
            }
            report.safety_burn = self.write_owed_burn(params.commit_reveal).await;
        }
        if let Some(send) = self.decide_unsent().await {
            report.send = send;
        }
        report.settle = self.settle_due().await;
        if let Some(parked) = self.state.cross(boundary)? {
            let outcome = self.unsent(parked, Unsent::TooLate);
            report.send = Step { epoch: Some(parked.epoch), outcome };
        }
        (report.close, report.audit) = self.close_if_due().await;
        self.within_epoch(params.commit_reveal, report).await;
        Ok(())
    }

    /// A failure of an operation whose oldest read is at `read_at`. When the node did not answer
    /// but answers its head, and that block is further back than a node without an archive is
    /// trusted to hold, the failure says how far: the block was pruned, the node is not down.
    async fn failure(&self, error: SignerError, read_at: Option<Block>) -> Outcome {
        let mut pruned_behind = None;
        if error.is_outage()
            && let Some(block) = read_at
            && let Ok(head) = self.signer.chain.head().await
        {
            let behind = head.block.get().saturating_sub(block.get());
            pruned_behind = (behind > RECENT_BLOCKS).then_some(behind);
        }
        Outcome::Failed(Failure { error, pruned_behind })
    }

    fn forget_graph(&self) {
        *self.graph.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    /// The metagraph at the chain's head, read once per tick.
    async fn graph(&self) -> Result<Metagraph, SignerError> {
        if let Some(graph) =
            self.graph.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
        {
            return Ok(graph);
        }
        let graph = self.signer.chain.metagraph(self.signer.config.netuid).await?;
        *self.graph.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(graph.clone());
        Ok(graph)
    }

    async fn our_uid(&self) -> Result<Uid, SignerError> {
        let graph = self.graph().await?;
        graph.uid_of(&self.signer.hotkey).ok_or(SignerError::Chain(ClientError::NoNeuron))
    }
}
