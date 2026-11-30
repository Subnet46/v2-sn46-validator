//! An in-memory chain with the rules experiments B and P observed on spec 497 (see the crate
//! docs). One subnet, a fixed set of neurons, blocks advanced by the test. Each client signs as
//! one hotkey; clients made from one `FakeChain` share its state.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use sn46_types::epoch::{ConsensusMode, WeightRow};
use sn46_types::ids::{Block, Coldkey, Hotkey, Netuid, Uid};

use crate::{
    ChainClient, ClientError, Head, Landed, Metagraph, Neuron, Refusal, Runtime, SubnetParams,
    row_lists,
};

/// Milliseconds per block of the fast local image (experiment P: about 0.31 s).
pub const BLOCK_MILLIS: u64 = 310;
/// Drand quicknet period.
pub const DRAND_PERIOD_MILLIS: u64 = 3_000;
/// The most blocks one `advance` call walks, so a test cannot spin for ever.
pub const ADVANCE_MAX: u64 = 1_000_000;

/// What a reveal did at an epoch boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// `TimelockedWeightsRevealed`: the commit was opened and stored.
    Revealed { uid: Uid },
    /// `WeightsSet`: a row was stored, plain or revealed.
    WeightsSet { uid: Uid },
}

#[derive(Debug, Clone)]
struct Commit {
    uid: Uid,
    row: Vec<(Uid, u16)>,
    round: u64,
    /// Epoch boundaries this commit has already missed.
    missed: u8,
}

#[derive(Debug)]
struct State {
    runtime: Runtime,
    block: u64,
    params: SubnetParams,
    owner_coldkey: Coldkey,
    neurons: Vec<Neuron>,
    weights: BTreeMap<Uid, Vec<(Uid, u16)>>,
    last_update: BTreeMap<Uid, u64>,
    commits: Vec<Commit>,
    /// Drand rounds the chain lags behind real time (its off-chain worker).
    drand_lag: u64,
    pending_server_emission: u64,
    /// Rao added to the miners' pool per block.
    emission_per_block: u64,
    events: BTreeMap<u64, Vec<Event>>,
    available: bool,
}

/// The shared chain; make a client per signing hotkey with [`FakeChain::client`].
#[derive(Debug, Clone)]
pub struct FakeChain {
    state: Arc<Mutex<State>>,
}

/// One hotkey's view of the fake chain.
#[derive(Debug, Clone)]
pub struct FakeClient {
    state: Arc<Mutex<State>>,
    signer: Hotkey,
}

/// How to build a fake subnet.
#[derive(Debug, Clone)]
pub struct FakeSubnet {
    pub runtime: Runtime,
    pub params: SubnetParams,
    pub owner_coldkey: Coldkey,
    pub neurons: Vec<Neuron>,
    pub emission_per_block: u64,
}

fn lock(state: &Mutex<State>) -> std::sync::MutexGuard<'_, State> {
    // A panicking test thread must not turn every later call into a second panic.
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

impl FakeChain {
    pub fn new(mut subnet: FakeSubnet) -> Self {
        subnet.neurons.sort_unstable_by_key(|n| n.uid);
        debug_assert!(subnet.neurons.len() <= crate::NEURONS_MAX);
        let block = subnet.params.last_epoch_block.get();
        let state = State {
            runtime: subnet.runtime,
            block,
            params: subnet.params,
            owner_coldkey: subnet.owner_coldkey,
            neurons: subnet.neurons,
            weights: BTreeMap::new(),
            last_update: BTreeMap::new(),
            commits: Vec::new(),
            drand_lag: 1,
            pending_server_emission: 0,
            emission_per_block: subnet.emission_per_block,
            events: BTreeMap::new(),
            available: true,
        };
        Self { state: Arc::new(Mutex::new(state)) }
    }

    pub fn client(&self, signer: Hotkey) -> FakeClient {
        FakeClient { state: Arc::clone(&self.state), signer }
    }

    /// Walk `blocks` blocks, running every epoch boundary on the way.
    pub fn advance(&self, blocks: u64) {
        debug_assert!(blocks <= ADVANCE_MAX, "a test advanced the fake too far");
        let mut s = lock(&self.state);
        for _ in 0..blocks.min(ADVANCE_MAX) {
            s.block = s.block.saturating_add(1);
            s.pending_server_emission =
                s.pending_server_emission.saturating_add(s.emission_per_block);
            if crate::next_boundary(s.params.last_epoch_block.get(), s.params.tempo) <= s.block {
                run_epoch(&mut s);
            }
        }
    }

    /// Blocks until the next epoch boundary (1 when the next block is one).
    pub fn blocks_to_epoch(&self) -> u64 {
        let s = lock(&self.state);
        crate::blocks_to_boundary(s.block, s.params.last_epoch_block.get(), s.params.tempo)
    }

    pub fn events_at(&self, block: Block) -> Vec<Event> {
        lock(&self.state).events.get(&block.get()).cloned().unwrap_or_default()
    }

    /// The row Yuma pays for `uid` now: `None` when it has none or it is past the cutoff.
    pub fn counted_row(&self, uid: Uid) -> Option<Vec<(Uid, u16)>> {
        let s = lock(&self.state);
        let updated = *s.last_update.get(&uid)?;
        let age = s.block.saturating_sub(updated);
        if s.params.mode == ConsensusMode::Yuma && age > s.params.activity_cutoff_blocks {
            return None;
        }
        s.weights.get(&uid).cloned()
    }

    pub fn set_mode(&self, mode: ConsensusMode, commit_reveal: bool) {
        let mut s = lock(&self.state);
        s.params.mode = mode;
        s.params.commit_reveal = commit_reveal;
    }
    pub fn set_rate_limit(&self, blocks: u64) {
        lock(&self.state).params.weights_rate_limit = blocks;
    }
    pub fn set_available(&self, available: bool) {
        lock(&self.state).available = available;
    }
    /// The runtime the node reports (to test the start-up check).
    pub fn set_runtime(&self, runtime: Runtime) {
        lock(&self.state).runtime = runtime;
    }
    /// How many drand rounds the chain's store lags behind real time.
    pub fn set_drand_lag(&self, rounds: u64) {
        lock(&self.state).drand_lag = rounds;
    }
}

fn drand_round(s: &State) -> u64 {
    let millis = s.block.saturating_mul(BLOCK_MILLIS);
    (millis / DRAND_PERIOD_MILLIS).saturating_sub(s.drand_lag)
}

/// Every UID of a row is a registered neuron (the runtime's `UidVecContainInvalidOne` check).
fn registered(s: &State, row: &[(Uid, u16)]) -> bool {
    row.iter().all(|(uid, _)| s.neurons.iter().any(|n| n.uid == *uid))
}

fn run_epoch(s: &mut State) {
    let block = s.block;
    s.params.last_epoch_block = Block::new(block);
    s.pending_server_emission = 0;
    let stored_round = drand_round(s);
    let mut kept = Vec::new();
    for mut commit in std::mem::take(&mut s.commits) {
        // A commit that already missed its boundary is cleaned at the next one with no event,
        // even if its round has arrived since (experiment B).
        if commit.missed > 0 {
            continue;
        }
        // Opened but naming an unregistered UID: dropped with no event (Codex pass 4).
        if commit.round <= stored_round && !registered(s, &commit.row) {
            continue;
        }
        if commit.round <= stored_round {
            s.weights.insert(commit.uid, commit.row.clone());
            s.last_update.insert(commit.uid, block);
            let events = s.events.entry(block).or_default();
            events.push(Event::Revealed { uid: commit.uid });
            events.push(Event::WeightsSet { uid: commit.uid });
        } else {
            // Not decryptable yet: kept for one more epoch, then cleaned with no event.
            commit.missed = 1;
            kept.push(commit);
        }
    }
    s.commits = kept;
}

impl FakeClient {
    fn read<T>(&self, f: impl FnOnce(&State) -> Result<T, ClientError>) -> Result<T, ClientError> {
        let s = lock(&self.state);
        if !s.available {
            return Err(ClientError::Unavailable);
        }
        f(&s)
    }

    fn signer_uid(s: &State, signer: &Hotkey) -> Result<Uid, ClientError> {
        s.neurons.iter().find(|n| n.hotkey == *signer).map(|n| n.uid).ok_or(ClientError::NoNeuron)
    }

    /// The checks subtensor runs before a row from `uid` is accepted, plain or committed.
    fn admit(s: &State, uid: Uid) -> Result<(), ClientError> {
        let last = s.last_update.get(&uid).copied();
        let limit = s.params.weights_rate_limit;
        if last.is_some_and(|at| s.block.saturating_sub(at) < limit) {
            return Err(ClientError::Refused(Refusal::TooFast));
        }
        if s.params.mode == ConsensusMode::Null {
            let graph = metagraph_of(s);
            if graph.stake_leader() != Some(uid) {
                return Err(ClientError::Refused(Refusal::NotPermitted));
            }
        }
        // Under Yuma a row needs a validator permit (Codex pass 3).
        let permitted = s.neurons.iter().any(|n| n.uid == uid && n.validator_permit);
        if s.params.mode == ConsensusMode::Yuma && !permitted {
            let name = "SubtensorModule.NeuronNoValidatorPermit".to_owned();
            return Err(ClientError::Refused(Refusal::Module(name)));
        }
        Ok(())
    }

    /// Commit a row for the reveal at the next epoch boundary, decryptable at drand `round`
    /// (commit-reveal on). The fake keeps the row in the clear; the real client encrypts it.
    pub fn commit(
        &self,
        netuid: Netuid,
        row: &WeightRow,
        round: u64,
    ) -> Result<Landed, ClientError> {
        let mut s = lock(&self.state);
        if !s.available {
            return Err(ClientError::Unavailable);
        }
        if netuid != s.params.netuid {
            return Err(ClientError::NoSubnet);
        }
        if !s.params.commit_reveal {
            return Err(ClientError::Refused(Refusal::Module("CommitRevealDisabled".into())));
        }
        let uid = Self::signer_uid(&s, &self.signer)?;
        Self::admit(&s, uid)?;
        // Under Null a later commit from the same hotkey replaces the pending one; under Yuma both
        // stay queued and both reveal (experiment P).
        if s.params.mode == ConsensusMode::Null {
            s.commits.retain(|c| c.uid != uid);
        }
        let commit = Commit { uid, row: row.stored(), round, missed: 0 };
        s.commits.push(commit);
        let block = s.block;
        s.last_update.insert(uid, block);
        Ok(Landed { block: Block::new(block) })
    }
}

fn metagraph_of(s: &State) -> Metagraph {
    Metagraph {
        netuid: s.params.netuid,
        block: Block::new(s.block),
        owner_coldkey: s.owner_coldkey,
        neurons: s.neurons.clone(),
    }
}

impl ChainClient for FakeClient {
    async fn runtime(&self) -> Result<Runtime, ClientError> {
        self.read(|s| Ok(s.runtime))
    }
    async fn head(&self) -> Result<Head, ClientError> {
        self.read(|s| {
            let timestamp_ms = s.block.saturating_mul(BLOCK_MILLIS);
            Ok(Head { block: Block::new(s.block), timestamp_ms })
        })
    }
    async fn subnet(&self, netuid: Netuid) -> Result<SubnetParams, ClientError> {
        self.read(
            |s| if netuid == s.params.netuid { Ok(s.params) } else { Err(ClientError::NoSubnet) },
        )
    }
    async fn metagraph(&self, netuid: Netuid) -> Result<Metagraph, ClientError> {
        self.read(|s| {
            if netuid != s.params.netuid {
                return Err(ClientError::NoSubnet);
            }
            Ok(metagraph_of(s))
        })
    }
    async fn weights(&self, netuid: Netuid, uid: Uid) -> Result<Vec<(Uid, u16)>, ClientError> {
        self.read(|s| {
            if netuid != s.params.netuid {
                return Err(ClientError::NoSubnet);
            }
            Ok(s.weights.get(&uid).cloned().unwrap_or_default())
        })
    }
    async fn pending_server_emission(&self, netuid: Netuid) -> Result<u64, ClientError> {
        self.read(|s| {
            if netuid == s.params.netuid {
                Ok(s.pending_server_emission)
            } else {
                Err(ClientError::NoSubnet)
            }
        })
    }
    async fn drand_round(&self) -> Result<u64, ClientError> {
        self.read(|s| Ok(drand_round(s)))
    }
    async fn set_weights(&self, netuid: Netuid, row: &WeightRow) -> Result<Landed, ClientError> {
        let mut s = lock(&self.state);
        if !s.available {
            return Err(ClientError::Unavailable);
        }
        if netuid != s.params.netuid {
            return Err(ClientError::NoSubnet);
        }
        let uid = Self::signer_uid(&s, &self.signer)?;
        if s.params.commit_reveal {
            return Err(ClientError::Refused(Refusal::NotPermitted));
        }
        Self::admit(&s, uid)?;
        if !registered(&s, &row.stored()) {
            let name = "SubtensorModule.UidVecContainInvalidOne".to_owned();
            return Err(ClientError::Refused(Refusal::Module(name)));
        }
        let (uids, weights) = row_lists(row);
        debug_assert_eq!(uids.len(), weights.len());
        let block = s.block;
        s.weights.insert(uid, row.stored());
        s.last_update.insert(uid, block);
        s.events.entry(block).or_default().push(Event::WeightsSet { uid });
        Ok(Landed { block: Block::new(block) })
    }
}
