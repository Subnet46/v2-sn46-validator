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
    assert_eq!(
        confirm_plan(&ours, NETUID, &Hotkey::from_public_key(VALIDATOR), &committed).await,
        Err(ClientError::BoundaryNotReached)
    );
    fake.advance(fake.blocks_to_epoch());
    confirm_plan(&ours, NETUID, &Hotkey::from_public_key(VALIDATOR), &committed).await.unwrap();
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
    assert_eq!(
        confirm_plan(&ours, NETUID, &Hotkey::from_public_key(VALIDATOR), &committed).await,
        Err(ClientError::NotRevealed)
    );
}

/// The boundary a mode A row paid at, for a chain that reveals `lag` blocks after its epoch.
async fn paid_at_with_reveal_lag(lag: u64) -> (u64, u64) {
    let fake = chain(ConsensusMode::Yuma, true);
    fake.set_tempo(360);
    fake.set_reveal_lag(lag);
    fake.advance(fake.blocks_to_epoch());
    let ours = fake.client(Hotkey::from_public_key(VALIDATOR));
    let claim_end = ours.subnet(NETUID).await.unwrap().last_epoch_block;
    fake.advance(2);
    commit_plan(&ours, NETUID, &Plan::Real(real_row())).await.unwrap();
    let validator = Hotkey::from_public_key(VALIDATOR);
    let paying = || sn46_epoch::view::paying_boundary(&ours, NETUID, claim_end, &validator);
    fake.advance(fake.blocks_to_epoch());
    let first = ours.subnet(NETUID).await.unwrap().last_epoch_block.get();
    if lag > 0 {
        // Not known until every block a late reveal may land in is on chain.
        assert_eq!(paying().await.unwrap(), None, "the reveal window is still open");
        fake.advance(sn46_chain::REVEAL_LAG_MAX);
        assert_eq!(paying().await.unwrap(), None, "the next epoch has not run");
        fake.advance(fake.blocks_to_epoch());
    }
    (first, paying().await.unwrap().unwrap().get())
}

#[tokio::test]
async fn a_row_revealed_in_its_epoch_block_paid_there_and_one_revealed_later_at_the_next() {
    let (first, paid) = paid_at_with_reveal_lag(0).await;
    assert_eq!(paid, first, "experiment P: revealed before the epoch paid");
    let (first, paid) = paid_at_with_reveal_lag(1).await;
    assert_eq!(paid, first + 360, "the DO localnet: the next epoch paid");
}
