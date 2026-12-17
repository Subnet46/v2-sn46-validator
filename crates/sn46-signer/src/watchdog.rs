//! The burn-only watchdog (Niki, triage B). The chain keeps paying the last row until a new one
//! replaces it, and a row from another hotkey cannot override ours (C3), so the watchdog holds a
//! copy of our validator hotkey. It can only ever write the burn row: this module has no row
//! builder and the watchdog has no database role, so a stolen or buggy watchdog can at worst burn.
//!
//! Dead-man rule: when the epoch is nearly over (fewer than `margin` blocks to its boundary) and
//! our hotkey has written nothing since the previous epoch began (no commit in mode A, no row and
//! no burn re-store in mode B), the primary is silent: the watchdog writes the burn row itself. It
//! reads the chain only, never the primary's database.
//!
//! Two epochs, not one: at short tempos (10 on the DO localnet) the primary in mode A closes only
//! every other boundary, because a close waits for the previous one's reveal to settle, so one
//! epoch without a write is its normal cadence. The cost is the bound: a dead primary is replaced
//! within [`dead_man_bound_blocks`] blocks of its last write.

use sn46_chain::{
    ChainClient, ClientError, REVEAL_LAG_MAX, SubnetParams, blocks_to_boundary,
    commit_for_next_boundary,
};
use sn46_types::ids::{Block, Hotkey, Netuid, Uid};

use crate::burn::{BurnRefused, checked_row};

/// On mainnet the watchdog acts 200 blocks (40 minutes) before the boundary (PRD P6).
pub const DEAD_MAN_MARGIN_BLOCKS: u64 = 200;

/// The margin for a tempo: 200 blocks, or half the epoch when epochs are shorter (local chain),
/// so a burn commit still finds an unpublished drand round before the boundary.
pub fn margin(tempo: u16) -> u64 {
    DEAD_MAN_MARGIN_BLOCKS.min(u64::from(tempo) / 2).max(1)
}

/// The most blocks from the primary's last own write to the watchdog's burn row: the rest of that
/// epoch, the next one (the primary may skip it), and the one after up to its margin. Three epochs
/// of `tempo + 1` blocks (subtensor runs an epoch every `tempo + 1` blocks); 33 blocks, about 7
/// minutes, at tempo 10; in mode A the burn row is revealed at the boundary that follows.
pub fn dead_man_bound_blocks(tempo: u16) -> u64 {
    u64::from(tempo).saturating_add(1).saturating_mul(3)
}

/// What one look at the chain decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Watch {
    /// The primary wrote this epoch or the one before, or the epoch is not yet near its end.
    Quiet { head: Block, primary_seen_blocks_ago: u64, epoch: Shape },
    /// The primary was silent: the burn row was written (set, or committed in mode A).
    Burned { head: Block, epoch: Shape },
}

/// The epoch the look saw: its last boundary and tempo (for the updater's report).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shape {
    pub last_epoch: Block,
    pub tempo: u16,
}

impl Watch {
    pub const fn head(&self) -> Block {
        match self {
            Self::Quiet { head, .. } | Self::Burned { head, .. } => *head,
        }
    }
    pub const fn epoch(&self) -> Shape {
        match self {
            Self::Quiet { epoch, .. } | Self::Burned { epoch, .. } => *epoch,
        }
    }
}

/// One look; writes the burn row when the dead-man rule says so.
pub async fn watch<C: ChainClient>(
    chain: &C,
    netuid: Netuid,
    burn_uid: Uid,
    ours: &Hotkey,
) -> Result<Watch, ClientError> {
    watch_with(chain, netuid, burn_uid, ours, &mut None).await
}

/// As `watch`, with our UID remembered between checks in `known` together with the epoch (its
/// `LastEpochBlock`) in which it was last checked against the metagraph. The metagraph (hundreds
/// of requests, against a public node's per-client work budget: control, 5 Dec) is read when no
/// UID is known, once per epoch near its end before liveness is judged (a UID recycled to another
/// validator must not pass for our primary: Codex), and before a burn.
pub async fn watch_with<C: ChainClient>(
    chain: &C,
    netuid: Netuid,
    burn_uid: Uid,
    ours: &Hotkey,
    known: &mut Option<(Uid, Block)>,
) -> Result<Watch, ClientError> {
    let head = chain.tip().await?.block;
    let params = chain.subnet_at(netuid, head).await?;
    let remaining = blocks_to_boundary(head.get(), params.last_epoch_block.get(), params.tempo);
    let near_end = remaining <= margin(params.tempo);
    let epoch = params.last_epoch_block;
    // `checked` is the epoch whose near-end window last confirmed the UID; a UID first learnt
    // early in an epoch is confirmed again near its end (Codex pass 2).
    let us = match *known {
        Some((us, checked)) if !near_end || checked == epoch => us,
        _ => {
            let us = chain.metagraph(netuid).await?.uid_of(ours).ok_or(ClientError::NoNeuron)?;
            let checked = if near_end { epoch } else { Block::new(0) };
            *known = Some((us, checked));
            us
        }
    };
    let last = chain.last_update(netuid, us).await?;
    let seen = head.get().saturating_sub(last.get());
    let shape = Shape { last_epoch: epoch, tempo: params.tempo };
    if !near_end || primary_alive(chain, netuid, ours, &params, last).await? {
        return Ok(Watch::Quiet { head, primary_seen_blocks_ago: seen, epoch: shape });
    }
    let graph = chain.metagraph(netuid).await?;
    let now_us = graph.uid_of(ours).ok_or(ClientError::NoNeuron)?;
    if now_us != us {
        // Our UID moved: judge again with the right `LastUpdate` at the next check.
        *known = Some((now_us, epoch));
        return Ok(Watch::Quiet { head, primary_seen_blocks_ago: seen, epoch: shape });
    }
    let burn = match checked_row(params.mode, burn_uid, &graph, ours) {
        Ok(burn) => burn,
        Err(BurnRefused::NotRegistered) => return Err(ClientError::NoNeuron),
        Err(BurnRefused::Metagraph(_)) => return Err(ClientError::Decode("metagraph")),
        // A burn UID not the owner's, or ours while we are not the owner hotkey: burning there
        // would pay someone.
        Err(BurnRefused::Check(_)) => {
            return Err(ClientError::Decode("the burn row is refused by the P8 checks"));
        }
    };
    if params.commit_reveal {
        commit_for_next_boundary(chain, netuid, &burn).await?;
    } else {
        chain.set_weights(netuid, &burn).await?;
    }
    debug_assert!(burn.entries().is_empty(), "the watchdog writes nothing but burn");
    Ok(Watch::Burned { head, epoch: shape })
}

/// Whether our hotkey's last write (`last`, its `LastUpdate`) is the primary's, in this epoch or
/// the one before. A reveal is the chain's doing: it stands for a commit made in the epoch before
/// the one it landed in (the DO localnet reveals one block after the boundary), so a reveal in this
/// epoch keeps the primary alive and one in the previous epoch does not.
async fn primary_alive<C: ChainClient>(
    chain: &C,
    netuid: Netuid,
    ours: &Hotkey,
    params: &SubnetParams,
    last: Block,
) -> Result<bool, ClientError> {
    let this_epoch = params.last_epoch_block.get();
    // A commit included in the boundary block itself is the primary's too (`>=`).
    if last.get() >= this_epoch {
        return Ok(true);
    }
    // Mode B: the primary re-stores the burn row right after every boundary, so an epoch with no
    // write is a dead primary, and its last real row would pay again at this boundary (release
    // review P1-1). Two epochs are for mode A's close cadence only.
    if !params.commit_reveal {
        return Ok(false);
    }
    let before = Block::new(this_epoch.saturating_sub(1));
    let previous = chain.last_epoch_at(netuid, before).await?.get();
    if last.get() < previous {
        return Ok(false);
    }
    let late_reveal = params.commit_reveal
        && last.get() <= previous.saturating_add(REVEAL_LAG_MAX)
        && chain.revealed_row_at(netuid, ours, last).await?.is_some();
    Ok(!late_reveal)
}
