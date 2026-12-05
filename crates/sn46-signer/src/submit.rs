//! Sending the plan. Mode A (Yuma, commit-reveal on): the row is committed during N+1, encrypted
//! to a drand round the chain opens at N+1's boundary, and counts only once its reveal is seen
//! storing exactly the committed row. A fresh commit every epoch: the burn row when the gate says
//! so, so a failure burns rather than leaving an old row to pay.
//!
//! Mode B (null consensus, commit-reveal off): the row is set and read back from
//! `Weights[netuid, us]`; on any mismatch the burn row goes back as soon as the weights rate limit
//! allows (ADR 0009). After each payout the burn row is re-stored, so the default the chain keeps
//! paying while the primary is down is burn, not a real row (C5).

use sn46_chain::{
    ChainClient, ClientError, Committed, Landed, commit_for_next_boundary, confirm_reveal,
    rate_limit_open,
};
use sn46_payout::submit::read_back;
use sn46_types::epoch::WeightRow;
use sn46_types::ids::{Block, Hotkey, Netuid, Uid};

use crate::gate::Plan;

/// Mode A: commits the plan's row for the next epoch boundary.
pub async fn commit_plan<C: ChainClient>(
    chain: &C,
    netuid: Netuid,
    plan: &Plan,
) -> Result<Committed, ClientError> {
    let committed = commit_for_next_boundary(chain, netuid, plan.row()).await?;
    debug_assert_eq!(committed.row, plan.row().stored(), "what is committed is what was planned");
    Ok(committed)
}

/// Mode A, after the boundary: `Ok` when the commit was revealed storing the committed row;
/// `RevealPending` while the epoch that opens it has not run; otherwise the submission failed.
pub async fn confirm_plan<C: ChainClient>(
    chain: &C,
    netuid: Netuid,
    who: &Hotkey,
    committed: &Committed,
) -> Result<Block, ClientError> {
    confirm_reveal(chain, netuid, who, committed).await
}

/// What a mode B submission found when it read the row back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadBack {
    /// The chain stores exactly the row sent.
    Matched(Landed),
    /// The chain stores something else: the burn row must go back.
    Mismatch(Landed),
}

/// Mode B: sets `row` as `submitter` and reads it back. `corrupt` (dev builds only,
/// `--corrupt-readback`) alters what was read, to test the burn restore.
pub async fn set_and_read_back<C: ChainClient>(
    chain: &C,
    netuid: Netuid,
    submitter: Uid,
    row: &WeightRow,
    corrupt: bool,
) -> Result<ReadBack, ClientError> {
    // Never a submission inside the rate limit: finney does not refuse one cleanly (5 Dec), and a
    // write of unknown outcome costs the next row (release review P0).
    rate_limit_open(chain, netuid, submitter).await?;
    let landed = chain.set_weights(netuid, row).await?;
    let mut stored = chain.weights(netuid, submitter).await?;
    if corrupt {
        corrupt_first(&mut stored);
    }
    debug_assert!(stored.is_sorted_by(|a, b| a.0 < b.0), "weights are read sorted by UID");
    Ok(match read_back(row, &stored) {
        Ok(()) => ReadBack::Matched(landed),
        Err(_) => ReadBack::Mismatch(landed),
    })
}

/// Mode B: stores the burn row and checks it landed. An error means the chain keeps whatever it
/// had; the caller retries once the rate limit allows.
pub async fn restore_burn<C: ChainClient>(
    chain: &C,
    netuid: Netuid,
    submitter: Uid,
    burn: &WeightRow,
) -> Result<Landed, ClientError> {
    debug_assert!(burn.entries().is_empty(), "only the all-burn row is restored");
    match set_and_read_back(chain, netuid, submitter, burn, false).await? {
        ReadBack::Matched(landed) => Ok(landed),
        ReadBack::Mismatch(_) => {
            Err(ClientError::Decode("the burn row read back as something else"))
        }
    }
}

/// Changes one weight of `stored` (or adds one), so a read-back can only mismatch.
fn corrupt_first(stored: &mut Vec<(Uid, u16)>) {
    match stored.first_mut() {
        Some((_, weight)) => *weight = if *weight == 1 { 2 } else { weight.saturating_sub(1) },
        None => stored.push((Uid::new(0), 1)),
    }
}
