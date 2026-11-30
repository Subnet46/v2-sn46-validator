//! The subxt client against the local chain harness (mode B shape: commit-reveal off).

mod common;

use common::Localnet;
use sn46_chain::{ChainClient, ClientError, Refusal, check_runtime};
use sn46_types::epoch::{ConsensusMode, WeightRow};
use sn46_types::ids::Uid;

#[tokio::test]
async fn the_live_client_reads_the_subnet_and_stores_a_row_and_the_burn_row() {
    let Some(net) = Localnet::from_env("live") else { return };
    let _one = common::ONE_AT_A_TIME.lock().await;
    let ours = net.client("validator").await;
    let runtime = ours.runtime().await.unwrap();
    assert_eq!(runtime.spec_version, sn46_chain::live::SPEC_VERSION);
    assert_eq!(check_runtime(runtime, ours.runtime().await.unwrap()), Ok(()));

    let params = ours.subnet(net.netuid).await.unwrap();
    assert!(!params.commit_reveal, "the harness starts with commit-reveal off (mode B)");
    // The effective cutoff, 13.889 tempos (experiment B), not the legacy `ActivityCutoff`.
    let cutoff = sn46_chain::activity_cutoff_blocks(13_889, params.tempo);
    assert_eq!(params.activity_cutoff_blocks, cutoff);
    let graph = ours.metagraph(net.netuid).await.unwrap();
    assert_eq!(graph.uid_of(&ours.hotkey()), Some(net.uid("validator")));
    assert_ne!(graph.neuron(net.uid("m1")).unwrap().coldkey, graph.owner_coldkey);

    // A real row: two miners and the rest to burn. Read back as the chain stores it.
    let mode = ConsensusMode::Yuma;
    let entries = vec![(net.uid("m1"), 65_535), (net.uid("m2"), 20_000)];
    let row = WeightRow::for_mode(mode, entries, (net.burn_uid, 10_000)).unwrap();
    ours.set_weights(net.netuid, &row).await.unwrap();
    let stored = ours.weights(net.netuid, net.uid("validator")).await.unwrap();
    assert_eq!(stored, row.stored(), "what landed is what was sent");

    // The burn row, then re-stored after a real row (mode B's default).
    let burn = WeightRow::all_burn(mode, net.burn_uid);
    ours.set_weights(net.netuid, &burn).await.unwrap();
    assert_eq!(ours.weights(net.netuid, net.uid("validator")).await.unwrap(), burn.stored());
    ours.set_weights(net.netuid, &row).await.unwrap();
    ours.set_weights(net.netuid, &burn).await.unwrap();
    assert_eq!(ours.weights(net.netuid, net.uid("validator")).await.unwrap(), burn.stored());

    let head = ours.head().await.unwrap();
    assert!(head.timestamp_ms > 0);
    assert!(ours.drand_round().await.unwrap() > 0, "the node follows live drand");
}

#[tokio::test]
async fn a_row_the_runtime_rejects_is_a_refusal_with_its_name_not_an_outage() {
    let Some(net) = Localnet::from_env("live refusal") else { return };
    let _one = common::ONE_AT_A_TIME.lock().await;
    let ours = net.client("validator").await;
    // UID 999 is not registered: the extrinsic is included and fails in dispatch (Codex pass 2).
    let row =
        WeightRow::for_mode(ConsensusMode::Yuma, vec![(Uid::new(999), 65_535)], (net.burn_uid, 1));
    let refused = ours.set_weights(net.netuid, &row.unwrap()).await;
    match refused {
        Err(ClientError::Refused(Refusal::Module(name))) => {
            assert!(name.starts_with("SubtensorModule."), "{name}");
        }
        other => panic!("expected a named refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn a_netuid_that_does_not_exist_is_no_subnet_not_default_settings() {
    // Codex pass 4: storage maps answer defaults for a missing subnet.
    let Some(net) = Localnet::from_env("live no subnet") else { return };
    let ours = net.client("validator").await;
    let missing = sn46_types::ids::Netuid::new(250);
    assert_eq!(ours.subnet(missing).await, Err(ClientError::NoSubnet));
}

#[tokio::test]
async fn the_tip_is_the_best_head_ahead_of_the_finalized_one() {
    // Codex pass 4: the best-block stream's first item is a finalized block on chainHead_v1.
    let Some(net) = Localnet::from_env("live tip") else { return };
    let _one = common::ONE_AT_A_TIME.lock().await;
    let ours = net.client("validator").await;
    let mut ahead = 0;
    for _ in 0..5 {
        let finalized = ours.head().await.unwrap().block.get();
        let tip = ours.tip().await.unwrap().block.get();
        assert!(tip >= finalized, "tip {tip} behind finalized {finalized}");
        ahead += usize::from(tip > finalized);
        tokio::time::sleep(std::time::Duration::from_millis(700)).await;
    }
    assert!(ahead >= 3, "the tip was ahead of finality only {ahead} times in 5");
}
