//! The burn-only watchdog (Niki, triage B). The chain keeps paying the last row until a new one
//! replaces it, and a row from another hotkey cannot override ours (C3), so the watchdog holds a
//! copy of our validator hotkey. It can only ever write the burn row: this module has no row
//! builder and the watchdog has no database role, so a stolen or buggy watchdog can at worst burn.
//!
//! Dead-man rule: when the epoch is nearly over (fewer than `margin` blocks to its boundary) and
//! our hotkey has written nothing since the epoch began (no commit in mode A, no row and no burn
//! re-store in mode B), the primary is silent: the watchdog writes the burn row itself. It reads
//! the chain only, never the primary's database.

use sn46_chain::{
    ChainClient, ClientError, REVEAL_LAG_MAX, blocks_to_boundary, commit_for_next_boundary,
};
use sn46_epoch::view::payout_metagraph;
use sn46_payout::submit::{SubmitContext, check_before_submit};
use sn46_types::epoch::WeightRow;
use sn46_types::ids::{Block, Hotkey, Netuid, Uid};

/// On mainnet the watchdog acts 200 blocks (40 minutes) before the boundary (PRD P6).
pub const DEAD_MAN_MARGIN_BLOCKS: u64 = 200;

/// The margin for a tempo: 200 blocks, or half the epoch when epochs are shorter (local chain),
/// so a burn commit still finds an unpublished drand round before the boundary.
pub fn margin(tempo: u16) -> u64 {
    DEAD_MAN_MARGIN_BLOCKS.min(u64::from(tempo) / 2).max(1)
}

/// What one look at the chain decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Watch {
    /// The primary wrote this epoch, or the epoch is not yet near its end.
    Quiet { head: Block, primary_seen_blocks_ago: u64 },
    /// The primary was silent: the burn row was written (set, or committed in mode A).
    Burned { head: Block },
}

/// One look; writes the burn row when the dead-man rule says so.
pub async fn watch<C: ChainClient>(
    chain: &C,
    netuid: Netuid,
    burn_uid: Uid,
    ours: &Hotkey,
) -> Result<Watch, ClientError> {
    let head = chain.tip().await?.block;
    let params = chain.subnet_at(netuid, head).await?;
    let graph = chain.metagraph(netuid).await?;
    let us = graph.uid_of(ours).ok_or(ClientError::NoNeuron)?;
    let last = chain.last_update(netuid, us).await?;
    let seen = head.get().saturating_sub(last.get());
    let remaining = blocks_to_boundary(head.get(), params.last_epoch_block.get(), params.tempo);
    // A reveal of an earlier commit landing just after the boundary (the DO localnet reveals one
    // block late) moves `LastUpdate` too: it is the chain's doing, not the primary's.
    let late_reveal = params.commit_reveal
        && last.get() <= params.last_epoch_block.get().saturating_add(REVEAL_LAG_MAX)
        && chain.revealed_row_at(netuid, ours, last).await?.is_some();
    // A commit included in the boundary block itself is the primary's too (`>=`).
    let wrote_this_epoch = last >= params.last_epoch_block && !late_reveal;
    if wrote_this_epoch || remaining > margin(params.tempo) {
        return Ok(Watch::Quiet { head, primary_seen_blocks_ago: seen });
    }
    let burn = WeightRow::all_burn(params.mode, burn_uid);
    let metagraph = payout_metagraph(&graph).map_err(|_| ClientError::Decode("metagraph"))?;
    let context = SubmitContext { submitter: us, mode: params.mode, metagraph: &metagraph };
    if check_before_submit(&burn, &context).is_err() {
        // A burn UID that is ours or not the owner's: burning there would pay someone.
        return Err(ClientError::Decode("the burn row is refused by the P8 checks"));
    }
    if params.commit_reveal {
        commit_for_next_boundary(chain, netuid, &burn).await?;
    } else {
        chain.set_weights(netuid, &burn).await?;
    }
    debug_assert!(burn.entries().is_empty(), "the watchdog writes nothing but burn");
    Ok(Watch::Burned { head })
}
