//! The primary signer's close cycle, one `tick` every few seconds:
//!
//! 1. after a start, recover ([`recover`]): a stored summary not yet settled is rebuilt and waits
//!    for its settlement. Mode B keeps its row when the chain shows we set it in the epoch that
//!    pays it; anything else owes the burn row first;
//! 2. a row waiting for its payment is settled at the boundary that actually paid it, against what
//!    the chain credited there ([`settle`]); it is kept until its payout lines are stored;
//! 3. at a boundary, close the epoch that ended ([`close`]), have it audited ([`audit`]), and keep
//!    the plan; any failure of the close or the audit falls back to the burn row (fail closed);
//! 4. within the epoch, mode B puts the burn row back first (C5) and then sets the plan; mode A
//!    commits it ([`send`]). The gate runs again right before every send.
//!
//! What is held between ticks, and the moves between its parts, is [`state`].

pub mod audit;
pub mod close;
mod recover;
mod send;
pub mod settle;
pub mod state;

use std::sync::Arc;

use sn46_audit::price::QuoteCache;
use sn46_chain::{ChainClient, ClientError, Metagraph};
use sn46_epoch::source::EpochSource;
use sn46_log::sink::Logger;
use sn46_payout::summary::Settlement;
use sn46_types::ids::{Uid, UnixMillis};

use self::audit::Auditor;
use self::state::{Recovery, Seen, State};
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
    /// The settlement of the last paid epoch: the idle counts the next one starts from.
    previous: Option<Settlement>,
    /// The metagraph read once per tick (a full read is ~30 s on the finney entrypoint).
    graph: std::sync::Mutex<Option<Metagraph>>,
}

/// The longest settlement a tick waits for: a hung database or node must not hold the loop.
const SETTLE_LIMIT: std::time::Duration = std::time::Duration::from_secs(300);
/// The longest close and audit a tick waits for.
const CLOSE_LIMIT: std::time::Duration = std::time::Duration::from_secs(600);

/// `future`, or a `Ledger` error naming `what` once `limit` has passed.
async fn bounded<T>(
    limit: std::time::Duration,
    what: &'static str,
    future: impl std::future::Future<Output = Result<T, SignerError>>,
) -> Result<T, SignerError> {
    tokio::time::timeout(limit, future)
        .await
        .unwrap_or_else(|_| Err(SignerError::Ledger(format!("{what} timed out"))))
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
            previous: None,
            graph: std::sync::Mutex::new(None),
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

    /// One step. Safe to call often; returns the first error after doing all it could.
    pub async fn tick(&mut self) -> Result<(), SignerError> {
        self.forget_graph();
        let netuid = self.signer.config.netuid;
        let params = self.signer.chain.subnet(netuid).await?;
        if self.state.recovery() == Recovery::Owed {
            // Bounded: a stalled database must not keep the safety burn below from running.
            let recovered = bounded(SETTLE_LIMIT, "recovery", self.recover(params.commit_reveal));
            if let Err(e) = recovered.await {
                // The safety burn does not wait for the database: write it, then report.
                self.state.owe_burn();
                let _ = self.within_epoch(params.commit_reveal).await;
                return Err(e);
            }
        }
        let epoch = params.last_epoch_block;
        if matches!(self.state.see(epoch)?, Seen::Crossed { .. }) {
            // Mode B: the burn row goes back before anything slow (settling, the close and its
            // audit), so the last real row does not pay again meanwhile.
            if !params.commit_reveal {
                self.state.owe_burn();
            }
            let _ = self.write_owed_burn(params.commit_reveal).await;
        }
        let settled = bounded(SETTLE_LIMIT, "settlement", self.settle_due()).await;
        self.state.cross(epoch)?;
        let closed = self.close_if_due().await;
        let sent = self.within_epoch(params.commit_reveal).await;
        settled.and(closed).and(sent)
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
