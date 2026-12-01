//! Commit-reveal on the local chain (mode A shape): our ciphertext is one the chain opens.
//! Needs the harness with commit-reveal on: `scripts/v2-chain/localnet.sh cr on`.

mod common;

use std::time::{Duration, Instant};

use common::Localnet;
use sn46_chain::{ChainClient, Committed, commit_for_next_boundary, confirm_reveal};
use sn46_types::epoch::{ConsensusMode, WeightRow};
use sn46_types::ids::Netuid;

async fn wait_for_boundary(chain: &impl ChainClient, netuid: Netuid, committed: &Committed) {
    let deadline = Instant::now() + Duration::from_secs(600);
    while chain.subnet(netuid).await.unwrap().last_epoch_block < committed.boundary {
        assert!(Instant::now() < deadline, "no epoch boundary within 10 minutes");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn commit_and_reveal(net: &Localnet, chain: &impl ChainClient, row: &WeightRow) {
    // Bounded: on a tempo too short for any round to be both unpublished and stored by the
    // boundary, no window ever opens (Codex, 30 Nov).
    let deadline = Instant::now() + Duration::from_secs(300);
    let committed = loop {
        match commit_for_next_boundary(chain, net.netuid, row).await {
            Ok(c) => break c,
            Err(sn46_chain::ClientError::TooLateToCommit) => {
                assert!(
                    Instant::now() < deadline,
                    "no commit window in 5 minutes: tempo too short?"
                );
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            Err(other) => panic!("commit failed: {other:?}"),
        }
    };
    wait_for_boundary(chain, net.netuid, &committed).await;
    // Pending until the deferral window after the boundary has been seen in full; bounded.
    let decided = Instant::now() + Duration::from_secs(120);
    loop {
        match confirm_reveal(chain, net.netuid, &net.hotkey("validator"), &committed).await {
            Err(
                sn46_chain::ClientError::RevealPending
                | sn46_chain::ClientError::BoundaryNotReached,
            ) => {
                assert!(Instant::now() < decided, "the reveal window never closed");
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            other => break drop(other.unwrap()),
        }
    }
    let stored = chain.weights(net.netuid, net.uid("validator")).await.unwrap();
    assert_eq!(stored, row.stored(), "the revealed row is the row committed");
}

#[tokio::test]
async fn a_committed_row_is_revealed_by_the_chain_and_then_the_burn_row() {
    let Some(net) = Localnet::from_env("live_reveal") else { return };
    let ours = net.client("validator").await;
    if !ours.subnet(net.netuid).await.unwrap().commit_reveal {
        eprintln!("SKIPPED live_reveal: commit-reveal is off (scripts/v2-chain/localnet.sh cr on)");
        return;
    }
    let mode = ConsensusMode::Yuma;
    let entries = vec![(net.uid("m1"), 65_535), (net.uid("m3"), 7_000)];
    let row = WeightRow::for_mode(mode, entries, (net.burn_uid, 3_000)).unwrap();
    commit_and_reveal(&net, &ours, &row).await;
    commit_and_reveal(&net, &ours, &WeightRow::all_burn(mode, net.burn_uid)).await;
}
