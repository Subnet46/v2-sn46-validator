//! Mode A on the fake chain: the planned row is committed during N+1 and revealed at its boundary,
//! storing exactly the committed row; a commit not revealed is a failed submission.

#[path = "../../sn46-audit/tests/common/mod.rs"]
mod common;

use common::{NETUID, VALIDATOR, chain};
use sn46_chain::{ChainClient, ClientError};
use sn46_signer::gate::Plan;
use sn46_signer::submit::{commit_plan, confirm_plan};
use sn46_types::epoch::{ConsensusMode, WeightRow};
use sn46_types::ids::{Hotkey, Uid};

fn real_row() -> WeightRow {
    WeightRow::for_mode(ConsensusMode::Yuma, vec![(Uid::new(5), 65_535)], (Uid::new(0), 30_000))
        .unwrap()
}

#[tokio::test]
async fn a_committed_row_is_revealed_at_the_next_boundary_and_confirmed() {
    let fake = chain(ConsensusMode::Yuma, true);
    // An epoch long enough for drand's margins (tempo 360 at 0.31 s, as on the local chain).
    fake.set_tempo(360);
    fake.advance(fake.blocks_to_epoch());
    fake.advance(2);
    let ours = fake.client(Hotkey::from_public_key(VALIDATOR));
    let plan = Plan::Real(real_row());
    let committed = commit_plan(&ours, NETUID, &plan).await.unwrap();
    assert_eq!(confirm_plan(&ours, NETUID, &committed).await, Err(ClientError::BoundaryNotReached));
    fake.advance(fake.blocks_to_epoch());
    confirm_plan(&ours, NETUID, &committed).await.unwrap();
    let stored = ours.weights(NETUID, Uid::new(1)).await.unwrap();
    assert_eq!(stored, real_row().stored());
}

#[tokio::test]
async fn a_commit_the_chain_never_opens_is_a_failed_submission() {
    let fake = chain(ConsensusMode::Yuma, true);
    // An epoch long enough for drand's margins (tempo 360 at 0.31 s, as on the local chain).
    fake.set_tempo(360);
    fake.advance(fake.blocks_to_epoch());
    fake.advance(2);
    let ours = fake.client(Hotkey::from_public_key(VALIDATOR));
    let committed = commit_plan(&ours, NETUID, &Plan::Real(real_row())).await.unwrap();
    // The chain's drand store falls far behind: the commit's round is not there at the boundary.
    fake.set_drand_lag(1_000);
    fake.advance(fake.blocks_to_epoch());
    fake.advance(sn46_chain::DEFERRAL_LIMIT_BLOCKS + 1);
    assert_eq!(confirm_plan(&ours, NETUID, &committed).await, Err(ClientError::NotRevealed));
}
