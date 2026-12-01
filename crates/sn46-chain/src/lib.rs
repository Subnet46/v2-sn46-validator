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
pub mod reveal;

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
    #[error("chain_checks = \"localnet\" is refused by a release build")]
    ChecksNotAllowed,
    #[error("the chain answered with something this client cannot read: {0}")]
    Decode(&'static str),
    #[error("no such subnet")]
    NoSubnet,
    #[error("a neuron is missing from the metagraph")]
    NoNeuron,
    #[error("the commit was not revealed at its boundary")]
    NotRevealed,
    #[error("the commit's reveal window has not passed yet")]
    RevealPending,
    #[error("commit-reveal with a reveal period of {epochs} epochs is not supported")]
    UnsupportedRevealPeriod { epochs: u64 },
    #[error("the commit's boundary has not come yet")]
    BoundaryNotReached,
    #[error("the epoch boundary is too close to commit for it; commit after it")]
    TooLateToCommit,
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
    /// `Drand.LastStoredRound` as of `block`.
    fn drand_round_at(&self, block: Block)
    -> impl Future<Output = Result<u64, ClientError>> + Send;
    /// The best block (the chain tip), ahead of the finalized head that `head` reads. Timing that
    /// decides what is secret must use it: the finalized head can lag by many seconds.
    fn tip(&self) -> impl Future<Output = Result<Head, ClientError>> + Send;
    /// The subnet's settings as of `block`: timing that mixes the tempo and the epoch state must
    /// read both at one block (Codex pass 5).
    fn subnet_at(
        &self,
        netuid: Netuid,
        block: Block,
    ) -> impl Future<Output = Result<SubnetParams, ClientError>> + Send;
    /// The subnet's last epoch block as of `block` (`LastMechansimStepBlock` there).
    fn last_epoch_at(
        &self,
        netuid: Netuid,
        block: Block,
    ) -> impl Future<Output = Result<Block, ClientError>> + Send;
    /// Store `row` as this client's hotkey (`set_weights`), every entry burn included.
    fn set_weights(
        &self,
        netuid: Netuid,
        row: &WeightRow,
    ) -> impl Future<Output = Result<Landed, ClientError>> + Send;
    /// `Timestamp.Now` at an earlier block, to measure real block time.
    fn timestamp_at(&self, block: Block) -> impl Future<Output = Result<u64, ClientError>> + Send;
    /// Commit `row` encrypted to drand `round` (`commit_timelocked_weights`, commit-reveal on).
    fn commit_row(
        &self,
        netuid: Netuid,
        row: &WeightRow,
        round: u64,
    ) -> impl Future<Output = Result<Landed, ClientError>> + Send;
    /// The subnet's neurons and owner as of `block`: the auditor rebuilds a close from the same
    /// block the signer read.
    fn metagraph_at(
        &self,
        netuid: Netuid,
        block: Block,
    ) -> impl Future<Output = Result<Metagraph, ClientError>> + Send;
    /// `PendingServerEmission` as of `block`: the miners' pool collected by then.
    fn pending_server_emission_at(
        &self,
        netuid: Netuid,
        block: Block,
    ) -> impl Future<Output = Result<u64, ClientError>> + Send;
    /// `TotalHotkeyAlpha[hotkey, netuid]` as of `block`, in rao. What an epoch credited a miner is
    /// its change across the epoch block (experiment B).
    fn hotkey_alpha_at(
        &self,
        netuid: Netuid,
        hotkey: &Hotkey,
        block: Block,
    ) -> impl Future<Output = Result<u64, ClientError>> + Send;
    /// `LastUpdate[netuid][uid]`: the block of `uid`'s last row, plain or committed. The
    /// watchdog reads it to see whether the primary wrote anything this epoch.
    fn last_update(
        &self,
        netuid: Netuid,
        uid: Uid,
    ) -> impl Future<Output = Result<Block, ClientError>> + Send;
    /// When the block opened a commit of `who` (`TimelockedWeightsRevealed`), the row stored for
    /// it at the end of that block; `None` when it opened none.
    fn revealed_row_at(
        &self,
        netuid: Netuid,
        who: &Hotkey,
        block: Block,
    ) -> impl Future<Output = Result<Option<Vec<(Uid, u16)>>, ClientError>> + Send;
}

/// A commit waiting for its reveal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Committed {
    pub landed: Landed,
    pub round: u64,
    /// The epoch boundary that will reveal it.
    pub boundary: Block,
    /// What the reveal must store: the row's entries, burn included, sorted by UID.
    pub row: Vec<(Uid, u16)>,
}

/// The most blocks an epoch may run after its boundary before a commit counts as lost: a due epoch
/// slips when the per-block epoch cap defers it (experiment P), by one block per cap's worth of
/// subnets due with it; mainnet's 128 subnets at a cap of 2 slip at most 64 blocks.
pub const DEFERRAL_LIMIT_BLOCKS: u64 = 256;
/// The most epochs walked back to find the first one after a boundary (`DEFERRAL_LIMIT_BLOCKS`
/// spans at most this many epochs of the shortest tempo the owner may set, 360, plus one).
const EPOCH_WALK_MAX: u32 = 4;

/// Commit `row` for the next epoch boundary, with the round chosen from the chain's own clock
/// (`reveal::choose_round`). `TooLateToCommit` when the boundary is too close: commit after it.
pub async fn commit_for_next_boundary<C: ChainClient>(
    chain: &C,
    netuid: Netuid,
    row: &WeightRow,
) -> Result<Committed, ClientError> {
    // Everything that decides secrecy and timing is read at one block, the tip: with finality lag,
    // finalized reads choose a round quicknet has already published (Codex pass 2), and a tempo
    // read at another block than the epoch state misplaces the boundary (Codex pass 5).
    let now = chain.tip().await?;
    let params = chain.subnet_at(netuid, now.block).await?;
    // The round and the boundary are chosen for the next epoch; a longer reveal period would
    // reveal later than recorded and expose the row early (Codex pass 3).
    if params.reveal_period_epochs != 1 {
        return Err(ClientError::UnsupportedRevealPeriod { epochs: params.reveal_period_epochs });
    }
    let back = Block::new(now.block.get().saturating_sub(reveal::BLOCK_TIME_WINDOW));
    let earlier = Head { block: back, timestamp_ms: chain.timestamp_at(back).await? };
    let last = params.last_epoch_block.get();
    let to_boundary = blocks_to_boundary(now.block.get(), last, params.tempo);
    let stored_round = chain.drand_round_at(now.block).await?;
    let timing = reveal::Timing { stored_round, blocks_to_boundary: to_boundary, now, earlier };
    let round = reveal::choose_round(timing).ok_or(ClientError::TooLateToCommit)?;
    let landed = chain.commit_row(netuid, row, round).await?;
    // The boundary that reveals it follows the subnet's state at inclusion: a submission that
    // crossed the boundary it was planned for waits for the next one (Codex pass 2).
    let then = chain.subnet_at(netuid, landed.block).await?;
    let after = blocks_to_boundary(landed.block.get(), then.last_epoch_block.get(), then.tempo);
    let boundary = Block::new(landed.block.get().saturating_add(after));
    Ok(Committed { landed, round, boundary, row: row.stored() })
}

/// The most blocks after its epoch that a boundary's reveals land: 0 on experiment P's local chain,
/// 1 on the DO localnet (1 Dec, block 1697730 for the epoch at 1697729). A row revealed after its
/// epoch pays at the next one ([`first_epoch_from`]).
pub const REVEAL_LAG_MAX: u64 = 8;

/// Mode A: the block that revealed `committed` for `who`, once its boundary has run and the
/// reveal is stored with exactly the committed row. `RevealPending` until the epoch has run and
/// `REVEAL_LAG_MAX` blocks after it have been searched; `NotRevealed` when the commit was lost or
/// another row was stored.
pub async fn confirm_reveal<C: ChainClient>(
    chain: &C,
    netuid: Netuid,
    who: &Hotkey,
    committed: &Committed,
) -> Result<Block, ClientError> {
    let head = chain.head().await?.block;
    let first = committed.boundary.get();
    if head.get() < first {
        return Err(ClientError::BoundaryNotReached);
    }
    let mut epoch = chain.last_epoch_at(netuid, head).await?.get();
    if epoch < first {
        let lost = head.get() > first.saturating_add(DEFERRAL_LIMIT_BLOCKS);
        return Err(if lost { ClientError::NotRevealed } else { ClientError::RevealPending });
    }
    // The latest epoch may be a later one; walk back to the first at or after the boundary.
    for _ in 0..EPOCH_WALK_MAX {
        let Some(before) = epoch.checked_sub(1) else { break };
        let earlier = chain.last_epoch_at(netuid, Block::new(before)).await?.get();
        if earlier < first {
            break;
        }
        epoch = earlier;
    }
    debug_assert!(epoch >= first, "judged at an epoch at or after the boundary");
    let last = epoch.saturating_add(REVEAL_LAG_MAX);
    for block in epoch..=last.min(head.get()) {
        match chain.revealed_row_at(netuid, who, Block::new(block)).await? {
            Some(stored) if stored == committed.row => return Ok(Block::new(block)),
            Some(_) => return Err(ClientError::NotRevealed),
            None => {}
        }
    }
    Err(if head.get() < last { ClientError::RevealPending } else { ClientError::NotRevealed })
}

/// The most epochs walked back to the first at or after a block: about ten days of six-hour
/// epochs.
pub const FIRST_EPOCH_WALK_MAX: u32 = 40;

/// The first epoch block at or after `block`; `None` while none has run since.
pub async fn first_epoch_from<C: ChainClient>(
    chain: &C,
    netuid: Netuid,
    block: Block,
) -> Result<Option<Block>, ClientError> {
    let head = chain.head().await?.block;
    let mut epoch = chain.last_epoch_at(netuid, head).await?;
    if epoch < block {
        return Ok(None);
    }
    // An outage may have spanned several epochs.
    for _ in 0..FIRST_EPOCH_WALK_MAX {
        let Some(before) = epoch.get().checked_sub(1) else { break };
        let earlier = chain.last_epoch_at(netuid, Block::new(before)).await?;
        if earlier < block {
            return Ok(Some(epoch));
        }
        epoch = earlier;
    }
    Err(ClientError::Decode("the first epoch is further back than a walk goes"))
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

/// How strictly the live client checks the node's metadata against the one it was generated for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ChainChecks {
    /// The whole generated metadata at start, and every storage entry's hash on read.
    #[default]
    Strict,
    /// Test chains only: the spec version at start, storage read without its hash (which covers
    /// defaults a fast-block build changes). Calls keep their hash checks. Dev builds only.
    Localnet,
}

impl ChainChecks {
    /// The deployment file's `chain_checks` value; absent means `Strict`.
    pub fn parse(text: Option<&str>) -> Option<Self> {
        match text {
            None | Some("strict") => Some(Self::Strict),
            Some("localnet") => Some(Self::Localnet),
            Some(_) => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Localnet => "localnet",
        }
    }

    /// Whether this build may use the mode: a release build takes only `Strict`.
    pub fn allowed(self) -> bool {
        self == Self::Strict || cfg!(debug_assertions)
    }
}
