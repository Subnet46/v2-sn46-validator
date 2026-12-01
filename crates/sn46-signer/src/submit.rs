//! Sending the plan. Mode A (Yuma, commit-reveal on): the row is committed during N+1, encrypted
//! to a drand round the chain opens at N+1's boundary, and counts only once its reveal is seen
//! storing exactly the committed row. A fresh commit every epoch: the burn row when the gate says
//! so, so a failure burns rather than leaving an old row to pay.

use sn46_chain::{ChainClient, ClientError, Committed, commit_for_next_boundary, confirm_reveal};
use sn46_types::ids::Netuid;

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
    committed: &Committed,
) -> Result<(), ClientError> {
    confirm_reveal(chain, netuid, committed).await
}
