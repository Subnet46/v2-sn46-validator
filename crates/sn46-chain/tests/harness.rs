//! What the signer, control and delivery features rely on in the local chain harness.

mod common;

use common::Localnet;
use sn46_chain::ChainClient;

#[tokio::test]
async fn the_harness_subnet_has_the_shape_later_features_rely_on() {
    let Some(net) = Localnet::from_env("harness") else { return };
    let chain = net.client("validator").await;
    let graph = chain.metagraph(net.netuid).await.unwrap();
    // The burn UID is the owner's hotkey, under the owner coldkey.
    let burn = graph.neuron(net.burn_uid).unwrap();
    assert_eq!(burn.coldkey, graph.owner_coldkey);
    // Our validator and every miner are under coldkeys of their own, never the owner's.
    let mut coldkeys = Vec::new();
    for name in ["validator", "other", "m1", "m2", "m3"] {
        let n = graph.neuron(net.uid(name)).unwrap();
        assert_ne!(n.coldkey, graph.owner_coldkey, "{name} is under the owner coldkey");
        coldkeys.push(n.coldkey);
    }
    coldkeys.sort_unstable();
    coldkeys.dedup();
    assert_eq!(coldkeys.len(), 5, "distinct coldkeys");
    // Our validator carries the most stake, so it leads under null consensus.
    assert_eq!(graph.stake_leader(), Some(net.uid("validator")));
    let params = chain.subnet(net.netuid).await.unwrap();
    assert_eq!(params.weights_rate_limit, 0, "test-only: rows may be sent back to back");
}
