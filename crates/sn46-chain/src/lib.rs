//! The chain as the signer and the watchdog use it (GRILL Q1, PRD P6 "Crates").
//!
//! [`ChainClient`] is the narrow set of reads and writes the epoch job needs, with two
//! implementations (ADR 0019): the subxt client for a real node and [`fake::FakeChain`], an
//! in-memory model of the rules experiments B and P observed on spec 497:
//!
//! - **Rate limit:** a second row from one hotkey within `WeightsSetRateLimit` blocks is refused
//!   with custom error 6.
//! - **Who may write:** under null consensus only the stake leader's row counts, and a plaintext
//!   row is refused with custom error 255 while commit-reveal is on.
//! - **Commit-reveal:** a commit is revealed at the first epoch boundary after it, only if the
//!   drand round it names is already stored on chain; otherwise it waits one more epoch and is then
//!   dropped with no event. A missing reveal is a failed submission.
//! - **Expiry:** a Yuma row older than the activity cutoff (5,000 blocks, 13.9 tempos of 360) no
//!   longer counts, and the pool goes to stakers.
//!
//! Every call names a local or real node by URL; nothing here decides which network to use.

pub mod fake;
pub mod live;

use std::future::Future;

use sn46_types::epoch::{ConsensusMode, WeightRow};
use sn46_types::ids::{Block, Coldkey, Hotkey, Netuid, Uid};

/// The custom error subtensor returns for a row inside the weights rate limit (experiment B).
pub const CUSTOM_TOO_FAST: u8 = 6;
/// The custom error for a row the chain will not take from this hotkey now: not the stake leader
/// under null consensus, or a plaintext row while commit-reveal is on (experiment B).
pub const CUSTOM_NOT_PERMITTED: u8 = 255;
/// The most neurons one subnet holds (the chain's `MaxAllowedUids` bound).
pub const NEURONS_MAX: usize = 4_096;

/// The chain head, from a finalized block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Head {
    pub block: Block,
    /// `Timestamp.Now` of that block: the chain's own clock, used to measure real block time.
    pub timestamp_ms: u64,
}

/// What the runtime is, checked once at start-up against what this build was generated for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Runtime {
    pub spec_version: u32,
    /// Hash of the metadata of the pallets this client uses.
    pub metadata_hash: [u8; 32],
}

/// One subnet's settings that the epoch job depends on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubnetParams {
    pub netuid: Netuid,
    pub tempo: u16,
    pub mode: ConsensusMode,
    pub commit_reveal: bool,
    /// Blocks between two rows from one hotkey.
    pub weights_rate_limit: u64,
    /// A Yuma row older than this many blocks no longer counts: `ActivityCutoffFactorMilli x
    /// tempo / 1000` on spec 497 (13.889 tempos, experiment B), not the legacy `ActivityCutoff`,
    /// which stays 5,000 whatever the tempo. Null has no cutoff.
    pub activity_cutoff_blocks: u64,
    /// The block of the last epoch (`LastMechansimStepBlock`).
    pub last_epoch_block: Block,
    /// Epochs between a commit and its reveal (`RevealPeriodEpochs`).
    pub reveal_period_epochs: u64,
    /// The version key a row must carry (`WeightsVersionKey`).
    pub version_key: u64,
}

/// One registered neuron.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Neuron {
    pub uid: Uid,
    pub hotkey: Hotkey,
    /// Read from the chain, never taken from a miner.
    pub coldkey: Coldkey,
    pub validator_permit: bool,
    /// Alpha staked on the hotkey in this subnet, in rao.
    pub stake_rao: u64,
}

/// The subnet's neurons and its owner at one block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metagraph {
    pub netuid: Netuid,
    pub block: Block,
    pub owner_coldkey: Coldkey,
    /// Sorted by UID, at most [`NEURONS_MAX`].
    pub neurons: Vec<Neuron>,
}

impl Metagraph {
    pub fn neuron(&self, uid: Uid) -> Option<&Neuron> {
        debug_assert!(self.neurons.is_sorted_by(|a, b| a.uid < b.uid), "search needs order");
        let at = self.neurons.binary_search_by_key(&uid, |n| n.uid).ok()?;
        self.neurons.get(at)
    }
    pub fn uid_of(&self, hotkey: &Hotkey) -> Option<Uid> {
        self.neurons.iter().find(|n| n.hotkey == *hotkey).map(|n| n.uid)
    }
    /// Under null consensus, the only hotkey whose row counts: the permit holder with the most
    /// stake (ties to the lower UID, as the chain's sort is stable).
    pub fn stake_leader(&self) -> Option<Uid> {
        let permitted = self.neurons.iter().filter(|n| n.validator_permit);
        let leader = permitted.fold(None::<&Neuron>, |best, n| match best {
            Some(b) if b.stake_rao >= n.stake_rao => Some(b),
            _ => Some(n),
        });
        leader.map(|n| n.uid)
    }
}

/// A block an extrinsic was included in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Landed {
    pub block: Block,
}

/// Why the chain refused an extrinsic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Custom error 6: inside the weights rate limit.
    TooFast,
    /// Custom error 255: not the leader under null consensus, or plaintext under commit-reveal.
    NotPermitted,
    /// Another custom error code.
    Custom(u8),
    /// A pallet error, by name (`SubtensorModule.InvalidValue`).
    Module(String),
}

impl Refusal {
    pub fn from_custom(code: u8) -> Self {
        match code {
            CUSTOM_TOO_FAST => Self::TooFast,
            CUSTOM_NOT_PERMITTED => Self::NotPermitted,
            other => Self::Custom(other),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClientError {
    #[error("chain unavailable")]
    Unavailable,
    #[error("refused by the chain: {0:?}")]
    Refused(Refusal),
    #[error("runtime is spec {got}, metadata differs from the one this build was made for")]
    RuntimeMismatch { got: u32 },
    #[error("the chain answered with something this client cannot read: {0}")]
    Decode(&'static str),
    #[error("no such subnet")]
    NoSubnet,
    #[error("a neuron is missing from the metagraph")]
    NoNeuron,
}

/// Start-up check (GRILL Q1): the node runs the runtime this build was generated for. Anything
/// else is refused before a single row is built, because a renamed or reshaped call could store
/// something other than what was sent.
pub fn check_runtime(expected: Runtime, got: Runtime) -> Result<(), ClientError> {
    if got == expected {
        Ok(())
    } else {
        Err(ClientError::RuntimeMismatch { got: got.spec_version })
    }
}

/// The chain as the signer and the watchdog use it. Rows are written as the signing hotkey the
/// client was made with.
pub trait ChainClient: Send + Sync {
    fn runtime(&self) -> impl Future<Output = Result<Runtime, ClientError>> + Send;
    fn head(&self) -> impl Future<Output = Result<Head, ClientError>> + Send;
    fn subnet(
        &self,
        netuid: Netuid,
    ) -> impl Future<Output = Result<SubnetParams, ClientError>> + Send;
    fn metagraph(
        &self,
        netuid: Netuid,
    ) -> impl Future<Output = Result<Metagraph, ClientError>> + Send;
    /// `Weights[netuid, uid]`: the row as stored, every non-zero entry sorted by UID.
    fn weights(
        &self,
        netuid: Netuid,
        uid: Uid,
    ) -> impl Future<Output = Result<Vec<(Uid, u16)>, ClientError>> + Send;
    /// `PendingServerEmission`: the miners' pool collected so far for the next epoch, in rao.
    fn pending_server_emission(
        &self,
        netuid: Netuid,
    ) -> impl Future<Output = Result<u64, ClientError>> + Send;
    /// `Drand.LastStoredRound`: the newest drand pulse the chain has.
    fn drand_round(&self) -> impl Future<Output = Result<u64, ClientError>> + Send;
    /// Store `row` as this client's hotkey (`set_weights`), every entry burn included.
    fn set_weights(
        &self,
        netuid: Netuid,
        row: &WeightRow,
    ) -> impl Future<Output = Result<Landed, ClientError>> + Send;
}

/// The block of the next epoch boundary: on spec 497 `LastEpochBlock + tempo`, observed on the
/// local chain on 30 Nov (two epochs exactly `tempo` apart, `LastEpochBlock` moved to each), and
/// experiment P's rule after a tempo change. Not the older modular rule
/// `(block + netuid + 1) % (tempo + 1)`, which this runtime no longer follows.
pub fn next_boundary(last_epoch_block: u64, tempo: u16) -> u64 {
    last_epoch_block.saturating_add(u64::from(tempo))
}

/// Blocks from `block` to the next boundary, at least 1 (an overdue epoch fires next block).
pub fn blocks_to_boundary(block: u64, last_epoch_block: u64, tempo: u16) -> u64 {
    debug_assert!(tempo > 0, "a subnet with tempo 0 has no epochs");
    next_boundary(last_epoch_block, tempo).saturating_sub(block).max(1)
}

/// The Yuma activity cutoff in blocks: `factor_milli x tempo / 1000` (experiment B).
pub fn activity_cutoff_blocks(factor_milli: u64, tempo: u16) -> u64 {
    let blocks = u128::from(factor_milli).saturating_mul(u128::from(tempo)) / 1_000;
    u64::try_from(blocks).unwrap_or(u64::MAX)
}

/// The UID and weight lists `set_weights` takes for a row: everything the chain will store, the
/// burn included, sorted by UID.
pub fn row_lists(row: &WeightRow) -> (Vec<u16>, Vec<u16>) {
    let stored = row.stored();
    debug_assert!(!stored.is_empty(), "a row is never empty");
    stored.iter().map(|(uid, weight)| (uid.get(), *weight)).unzip()
}
