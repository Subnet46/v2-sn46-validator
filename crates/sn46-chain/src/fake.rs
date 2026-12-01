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
/// The fake's block 0 in Unix milliseconds: a real-looking time after quicknet's genesis, so the
/// rounds quicknet has published by a block's timestamp mean something (Codex pass 2).
pub const CLOCK_BASE_MILLIS: u64 = 1_800_000_000_000;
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
    /// Blocks the finalized head lags the tip (`head` reads finalized, `tip` the best block).
    finality_lag: u64,
    /// Every epoch block so far, oldest first.
    epochs: Vec<u64>,
    /// Every tempo and the block it took effect, oldest first.
    tempos: Vec<(u64, u16)>,
    /// Blocks the next due epoch is held back (the per-block epoch cap).
    defer: u64,
    pending_server_emission: u64,
    /// `TotalHotkeyAlpha` per hotkey: every change, as (block, total), oldest first.
    alpha: BTreeMap<Hotkey, Vec<(u64, u64)>>,
    /// Rao added to the miners' pool per block.
    emission_per_block: u64,
    events: BTreeMap<u64, Vec<Event>>,
    /// The row stored for a hotkey at the end of a block whose reveal opened one of its commits.
    revealed: BTreeMap<(u64, Uid), Vec<(Uid, u16)>>,
    /// Blocks after its epoch that a boundary's reveals land: 0 as on experiment P's chain (stored
    /// before the epoch pays), 1 as on the DO localnet (1 Dec: the epoch pays by the old row).
    reveal_lag: u64,
    /// Opened commits waiting for their reveal block, as (block, commit).
    due_reveals: Vec<(u64, Commit)>,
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
            finality_lag: 0,
            epochs: vec![block],
            tempos: vec![(block, subnet.params.tempo)],
            defer: 0,
            pending_server_emission: 0,
            alpha: BTreeMap::new(),
            emission_per_block: subnet.emission_per_block,
            events: BTreeMap::new(),
            revealed: BTreeMap::new(),
            reveal_lag: 0,
            due_reveals: Vec::new(),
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
                if s.defer > 0 {
                    s.defer = s.defer.saturating_sub(1);
                } else {
                    run_epoch(&mut s);
                }
            }
            apply_due_reveals(&mut s);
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
    /// Hold the next due epoch back by `blocks` (the per-block epoch cap, experiment P).
    pub fn defer_next_epoch(&self, blocks: u64) {
        lock(&self.state).defer = blocks;
    }
    /// A new tempo from the current block (the owner's call).
    pub fn set_tempo(&self, tempo: u16) {
        let mut s = lock(&self.state);
        let block = s.block;
        s.tempos.push((block, tempo));
        s.params.tempo = tempo;
    }
    /// `RevealPeriodEpochs`.
    pub fn set_reveal_period(&self, epochs: u64) {
        lock(&self.state).params.reveal_period_epochs = epochs;
    }
    /// How many blocks after its epoch a boundary's reveals land.
    pub fn set_reveal_lag(&self, blocks: u64) {
        lock(&self.state).reveal_lag = blocks;
    }
    /// How many blocks the finalized head lags the tip.
    pub fn set_finality_lag(&self, blocks: u64) {
        lock(&self.state).finality_lag = blocks;
    }
}

fn timestamp_of(block: u64) -> u64 {
    CLOCK_BASE_MILLIS.saturating_add(block.saturating_mul(BLOCK_MILLIS))
}

/// The newest round the chain had stored at `block`: what quicknet had published by then, less
/// the chain's lag.
fn drand_round_at(s: &State, block: u64) -> u64 {
    crate::reveal::published_round(timestamp_of(block)).saturating_sub(s.drand_lag)
}

/// What a reader at the finalized head sees, as the live client reads.
fn drand_round(s: &State) -> u64 {
    drand_round_at(s, finalized(s))
}

fn finalized(s: &State) -> u64 {
    s.block.saturating_sub(s.finality_lag)
}

/// Every UID of a row is a registered neuron (the runtime's `UidVecContainInvalidOne` check).
fn registered(s: &State, row: &[(Uid, u16)]) -> bool {
    row.iter().all(|(uid, _)| s.neurons.iter().any(|n| n.uid == *uid))
}

/// The row the epoch pays by: under Null the stake leader's; under Yuma, standing in for consensus,
/// the row of the permit holder with the most stake whose row is inside the activity cutoff. A
/// fake simplification: the live chain clips rows to stake-weighted consensus (experiment B).
fn counting_row(s: &State) -> Option<Vec<(Uid, u16)>> {
    let graph = metagraph_of(s);
    let uid = match s.params.mode {
        ConsensusMode::Null => graph.stake_leader()?,
        ConsensusMode::Yuma => {
            let fresh = |n: &&Neuron| {
                s.last_update.get(&n.uid).is_some_and(|at| {
                    s.block.saturating_sub(*at) <= s.params.activity_cutoff_blocks
                })
            };
            let permitted = graph.neurons.iter().filter(|n| n.validator_permit).filter(fresh);
            permitted.max_by_key(|n| (n.stake_rao, std::cmp::Reverse(n.uid)))?.uid
        }
    };
    s.weights.get(&uid).cloned()
}

/// Pays the miners' pool by the counting row, `pool x w / sum(w)` floored, into
/// `TotalHotkeyAlpha`; a UID of the owner's coldkey is burned, not credited (experiment B).
fn pay_pool(s: &mut State, block: u64) {
    let pool = s.pending_server_emission;
    let Some(row) = counting_row(s) else { return };
    let sum: u128 = row.iter().map(|(_, w)| u128::from(*w)).sum();
    if sum == 0 {
        return;
    }
    for (uid, w) in row {
        let Some(neuron) = s.neurons.iter().find(|n| n.uid == uid).copied() else { continue };
        if neuron.coldkey == s.owner_coldkey {
            continue;
        }
        let paid = u128::from(pool).saturating_mul(u128::from(w)).checked_div(sum).unwrap_or(0);
        let paid = u64::try_from(paid).unwrap_or(u64::MAX);
        debug_assert!(paid <= pool, "no entry is paid more than the pool");
        let history = s.alpha.entry(neuron.hotkey).or_default();
        let before = history.last().map_or(0, |(_, total)| *total);
        history.push((block, before.saturating_add(paid)));
    }
}

fn run_epoch(s: &mut State) {
    let block = s.block;
    s.params.last_epoch_block = Block::new(block);
    s.epochs.push(block);
    // The runtime opens commits with its own block's drand state; finality lag only changes what
    // clients read (Codex pass 3).
    let stored_round = drand_round_at(s, block);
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
            let at = block.saturating_add(s.reveal_lag);
            s.due_reveals.push((at, commit));
        } else {
            // Not decryptable yet: kept for one more epoch, then cleaned with no event.
            commit.missed = 1;
            kept.push(commit);
        }
    }
    s.commits = kept;
    // With no lag the boundary's reveals are stored before it pays (experiment P): a row revealed
    // here is the row this epoch pays by (signer Codex pass 1). With a lag they land later and
    // this epoch pays by the old row.
    apply_due_reveals(s);
    pay_pool(s, block);
    s.pending_server_emission = 0;
}

/// Stores the reveals due at the current block.
fn apply_due_reveals(s: &mut State) {
    let block = s.block;
    let (due, later): (Vec<_>, Vec<_>) =
        std::mem::take(&mut s.due_reveals).into_iter().partition(|(at, _)| *at <= block);
    s.due_reveals = later;
    for (_, commit) in due {
        s.weights.insert(commit.uid, commit.row.clone());
        s.revealed.insert((block, commit.uid), commit.row.clone());
        s.last_update.insert(commit.uid, block);
        let events = s.events.entry(block).or_default();
        events.push(Event::Revealed { uid: commit.uid });
        events.push(Event::WeightsSet { uid: commit.uid });
    }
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
}

/// The subnet's settings as of `block`: its tempo then and its last epoch by then.
fn params_at(s: &State, netuid: Netuid, block: u64) -> Result<SubnetParams, ClientError> {
    if netuid != s.params.netuid {
        return Err(ClientError::NoSubnet);
    }
    let last = s.epochs.iter().rev().find(|e| **e <= block).copied().unwrap_or(0);
    let tempo = s.tempos.iter().rev().find(|(at, _)| *at <= block).map_or(s.params.tempo, |t| t.1);
    Ok(SubnetParams { last_epoch_block: Block::new(last), tempo, ..s.params })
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
            let block = finalized(s);
            Ok(Head { block: Block::new(block), timestamp_ms: timestamp_of(block) })
        })
    }
    async fn subnet(&self, netuid: Netuid) -> Result<SubnetParams, ClientError> {
        // As of the finalized head, like the live client.
        self.read(|s| params_at(s, netuid, finalized(s)))
    }
    async fn subnet_at(&self, netuid: Netuid, block: Block) -> Result<SubnetParams, ClientError> {
        self.read(|s| params_at(s, netuid, block.get()))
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
    async fn drand_round_at(&self, block: Block) -> Result<u64, ClientError> {
        self.read(|s| Ok(drand_round_at(s, block.get())))
    }

    async fn tip(&self) -> Result<Head, ClientError> {
        self.read(|s| Ok(Head { block: Block::new(s.block), timestamp_ms: timestamp_of(s.block) }))
    }

    async fn last_epoch_at(&self, netuid: Netuid, block: Block) -> Result<Block, ClientError> {
        self.read(|s| {
            if netuid != s.params.netuid {
                return Err(ClientError::NoSubnet);
            }
            let last = s.epochs.iter().rev().find(|e| **e <= block.get()).copied();
            Ok(Block::new(last.unwrap_or(0)))
        })
    }

    async fn timestamp_at(&self, block: Block) -> Result<u64, ClientError> {
        self.read(|_| Ok(timestamp_of(block.get())))
    }

    async fn commit_row(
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
        s.commits.push(Commit { uid, row: row.stored(), round, missed: 0 });
        let block = s.block;
        s.last_update.insert(uid, block);
        Ok(Landed { block: Block::new(block) })
    }

    async fn metagraph_at(&self, netuid: Netuid, block: Block) -> Result<Metagraph, ClientError> {
        // The fake's neurons never change: the metagraph at any block is today's.
        self.read(|s| {
            if netuid != s.params.netuid {
                return Err(ClientError::NoSubnet);
            }
            Ok(Metagraph { block, ..metagraph_of(s) })
        })
    }

    async fn pending_server_emission_at(
        &self,
        netuid: Netuid,
        block: Block,
    ) -> Result<u64, ClientError> {
        self.read(|s| {
            if netuid != s.params.netuid {
                return Err(ClientError::NoSubnet);
            }
            // Collected every block since the last epoch at or before `block`.
            let last = s.epochs.iter().rev().find(|e| **e <= block.get()).copied().unwrap_or(0);
            Ok(s.emission_per_block.saturating_mul(block.get().saturating_sub(last)))
        })
    }

    async fn hotkey_alpha_at(
        &self,
        netuid: Netuid,
        hotkey: &Hotkey,
        block: Block,
    ) -> Result<u64, ClientError> {
        self.read(|s| {
            if netuid != s.params.netuid {
                return Err(ClientError::NoSubnet);
            }
            let history = s.alpha.get(hotkey).map_or(&[][..], Vec::as_slice);
            let at = history.iter().rev().find(|(b, _)| *b <= block.get());
            Ok(at.map_or(0, |(_, total)| *total))
        })
    }

    async fn last_update(&self, netuid: Netuid, uid: Uid) -> Result<Block, ClientError> {
        self.read(|s| {
            if netuid != s.params.netuid {
                return Err(ClientError::NoSubnet);
            }
            Ok(Block::new(s.last_update.get(&uid).copied().unwrap_or(0)))
        })
    }

    async fn revealed_row_at(
        &self,
        netuid: Netuid,
        who: &Hotkey,
        block: Block,
    ) -> Result<Option<Vec<(Uid, u16)>>, ClientError> {
        let who = *who;
        self.read(|s| {
            if netuid != s.params.netuid {
                return Err(ClientError::NoSubnet);
            }
            let uid = Self::signer_uid(s, &who)?;
            Ok(s.revealed.get(&(block.get(), uid)).cloned())
        })
    }
}
