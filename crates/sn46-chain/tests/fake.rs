//! The fake chain keeps the rules experiments B and P observed (PRD P6 "Tests": rate limit, non
//! leader, a missing reveal, the metadata check, and the Yuma expiry).

use sn46_chain::fake::{Event, FakeChain, FakeSubnet};
use sn46_chain::{ChainClient, ClientError, Neuron, Refusal, Runtime, SubnetParams, check_runtime};
use sn46_types::epoch::{ConsensusMode, WeightRow};
use sn46_types::ids::{Block, Coldkey, Hotkey, Netuid, Uid};

const NETUID: Netuid = Netuid::new(2);
const RUNTIME: Runtime = Runtime { spec_version: 497, metadata_hash: [7; 32] };

fn hot(n: u8) -> Hotkey {
    Hotkey::from_public_key([n; 32])
}

fn neuron(uid: u16, stake: u64, permit: bool) -> Neuron {
    let key = u8::try_from(uid).unwrap() + 1;
    Neuron {
        uid: Uid::new(uid),
        hotkey: hot(key),
        coldkey: Coldkey::from_public_key([key + 100; 32]),
        validator_permit: permit,
        stake_rao: stake,
    }
}

fn chain(mode: ConsensusMode, commit_reveal: bool) -> FakeChain {
    let params = SubnetParams {
        netuid: NETUID,
        tempo: 40,
        mode,
        commit_reveal,
        weights_rate_limit: 0,
        // 13.889 tempos of 40 (experiment B: 555.6 blocks).
        activity_cutoff_blocks: sn46_chain::activity_cutoff_blocks(13_889, 40),
        last_epoch_block: Block::new(1_000),
        reveal_period_epochs: 1,
        version_key: 0,
    };
    FakeChain::new(FakeSubnet {
        runtime: RUNTIME,
        params,
        owner_coldkey: Coldkey::from_public_key([1; 32]),
        neurons: vec![
            neuron(0, 0, false),
            neuron(1, 10_000, true),
            neuron(2, 1_000, true),
            neuron(3, 0, false),
        ],
        emission_per_block: 410,
    })
}

fn row(mode: ConsensusMode) -> WeightRow {
    WeightRow::for_mode(mode, vec![(Uid::new(3), 65_535)], (Uid::new(0), 30_000)).unwrap()
}

#[tokio::test]
async fn a_second_row_inside_the_rate_limit_is_refused_with_custom_error_6() {
    let fake = chain(ConsensusMode::Yuma, false);
    fake.set_rate_limit(100);
    let ours = fake.client(hot(2));
    ours.set_weights(NETUID, &row(ConsensusMode::Yuma)).await.unwrap();
    fake.advance(99);
    let again = ours.set_weights(NETUID, &row(ConsensusMode::Yuma)).await;
    assert_eq!(again, Err(ClientError::Refused(Refusal::TooFast)));
    fake.advance(1);
    assert!(ours.set_weights(NETUID, &row(ConsensusMode::Yuma)).await.is_ok());
    assert_eq!(Refusal::from_custom(6), Refusal::TooFast);
}

#[tokio::test]
async fn under_null_only_the_stake_leader_may_write() {
    let fake = chain(ConsensusMode::Null, false);
    let leader = fake.client(hot(2));
    let other = fake.client(hot(3));
    let refused = other.set_weights(NETUID, &row(ConsensusMode::Null)).await;
    assert_eq!(refused, Err(ClientError::Refused(Refusal::NotPermitted)));
    assert!(leader.set_weights(NETUID, &row(ConsensusMode::Null)).await.is_ok());
    let graph = leader.metagraph(NETUID).await.unwrap();
    assert_eq!(graph.stake_leader(), Some(Uid::new(1)));
    assert_eq!(Refusal::from_custom(255), Refusal::NotPermitted);
}

#[tokio::test]
async fn a_plaintext_row_is_refused_while_commit_reveal_is_on() {
    let fake = chain(ConsensusMode::Yuma, true);
    let ours = fake.client(hot(2));
    let refused = ours.set_weights(NETUID, &row(ConsensusMode::Yuma)).await;
    assert_eq!(refused, Err(ClientError::Refused(Refusal::NotPermitted)));
}

#[tokio::test]
async fn a_commit_is_revealed_at_the_next_epoch_when_its_round_is_stored() {
    let fake = chain(ConsensusMode::Yuma, true);
    let ours = fake.client(hot(2));
    let round = ours.drand_round().await.unwrap();
    ours.commit_row(NETUID, &row(ConsensusMode::Yuma), round).await.unwrap();
    let to_epoch = fake.blocks_to_epoch();
    fake.advance(to_epoch);
    let epoch = ours.subnet(NETUID).await.unwrap().last_epoch_block;
    let events = fake.events_at(epoch);
    assert!(events.contains(&Event::Revealed { uid: Uid::new(1) }), "{events:?}");
    let stored = ours.weights(NETUID, Uid::new(1)).await.unwrap();
    assert_eq!(stored, row(ConsensusMode::Yuma).stored());
}

#[tokio::test]
async fn a_commit_whose_round_is_not_stored_in_time_is_dropped_with_no_event() {
    let fake = chain(ConsensusMode::Yuma, true);
    let ours = fake.client(hot(2));
    let far = ours.drand_round().await.unwrap() + 10_000;
    ours.commit_row(NETUID, &row(ConsensusMode::Yuma), far).await.unwrap();
    for _ in 0..2 {
        let to_epoch = fake.blocks_to_epoch();
        fake.advance(to_epoch);
        let epoch = ours.subnet(NETUID).await.unwrap().last_epoch_block;
        assert!(fake.events_at(epoch).is_empty(), "a missing reveal is silent");
    }
    // Gone after the second epoch: a missing reveal event is a failed submission, nothing stored.
    assert!(ours.weights(NETUID, Uid::new(1)).await.unwrap().is_empty());
}

#[tokio::test]
async fn a_yuma_row_past_the_activity_cutoff_no_longer_counts() {
    let fake = chain(ConsensusMode::Yuma, false);
    let ours = fake.client(hot(2));
    ours.set_weights(NETUID, &row(ConsensusMode::Yuma)).await.unwrap();
    fake.advance(555);
    assert!(fake.counted_row(Uid::new(1)).is_some());
    fake.advance(1);
    assert!(fake.counted_row(Uid::new(1)).is_none(), "13.9 tempos of 40: stakers are paid");
}

#[tokio::test]
async fn a_node_with_other_metadata_is_refused_at_start() {
    let fake = chain(ConsensusMode::Yuma, false);
    let client = fake.client(hot(2));
    assert_eq!(check_runtime(RUNTIME, client.runtime().await.unwrap()), Ok(()));
    fake.set_runtime(Runtime { spec_version: 497, metadata_hash: [8; 32] });
    let got = client.runtime().await.unwrap();
    assert_eq!(check_runtime(RUNTIME, got), Err(ClientError::RuntimeMismatch { got: 497 }));
}

#[tokio::test]
async fn an_unavailable_chain_is_an_error_not_a_default() {
    let fake = chain(ConsensusMode::Yuma, false);
    let client = fake.client(hot(2));
    fake.set_available(false);
    assert_eq!(client.head().await, Err(ClientError::Unavailable));
    assert_eq!(client.weights(NETUID, Uid::new(1)).await, Err(ClientError::Unavailable));
}

#[test]
fn epochs_come_every_tempo_blocks_from_the_last_one() {
    let fake = chain(ConsensusMode::Yuma, false);
    assert_eq!(fake.blocks_to_epoch(), 40, "tempo 40 from the epoch at block 1,000");
    fake.advance(40);
    assert_eq!(fake.blocks_to_epoch(), 40);
    fake.advance(39);
    assert_eq!(fake.blocks_to_epoch(), 1);
}

#[test]
fn the_cutoff_scales_with_tempo_not_the_legacy_5000() {
    assert_eq!(sn46_chain::activity_cutoff_blocks(13_889, 40), 555);
    assert_eq!(sn46_chain::activity_cutoff_blocks(13_889, 360), 5_000);
    assert_eq!(sn46_chain::activity_cutoff_blocks(13_889, 50_400), 700_005);
}

#[tokio::test]
async fn under_yuma_two_commits_both_stay_queued_and_both_reveal() {
    // Experiment P: under Yuma the queue held both commits and both revealed; under Null the
    // second replaced the first.
    let fake = chain(ConsensusMode::Yuma, true);
    let ours = fake.client(hot(2));
    let round = ours.drand_round().await.unwrap();
    let first =
        WeightRow::for_mode(ConsensusMode::Yuma, vec![(Uid::new(3), 65_535)], (Uid::new(0), 1))
            .unwrap();
    ours.commit_row(NETUID, &first, round).await.unwrap();
    ours.commit_row(NETUID, &row(ConsensusMode::Yuma), round + 1_000_000).await.unwrap();
    fake.advance(fake.blocks_to_epoch());
    let epoch = ours.subnet(NETUID).await.unwrap().last_epoch_block;
    assert!(
        fake.events_at(epoch).contains(&Event::Revealed { uid: Uid::new(1) }),
        "the first one opens"
    );
    assert_eq!(ours.weights(NETUID, Uid::new(1)).await.unwrap(), first.stored());
}

#[tokio::test]
async fn a_commit_that_missed_its_boundary_is_cleaned_at_the_next_even_if_its_round_arrived() {
    // Experiment B: a round 1 later than the pulse stored at the first boundary was still pending
    // after it and gone after the second, with no event.
    let fake = chain(ConsensusMode::Yuma, true);
    let ours = fake.client(hot(2));
    let round = ours.drand_round().await.unwrap();
    ours.commit_row(NETUID, &row(ConsensusMode::Yuma), round).await.unwrap();
    fake.set_drand_lag(1_000);
    fake.advance(fake.blocks_to_epoch());
    fake.set_drand_lag(1);
    fake.advance(fake.blocks_to_epoch());
    let epoch = ours.subnet(NETUID).await.unwrap().last_epoch_block;
    assert!(fake.events_at(epoch).is_empty(), "expired, not revealed");
    assert!(ours.weights(NETUID, Uid::new(1)).await.unwrap().is_empty());
}

#[tokio::test]
async fn a_hotkey_without_a_validator_permit_cannot_write_under_yuma() {
    // Codex pass 3: the runtime refuses a row from a neuron without a validator permit.
    let fake = chain(ConsensusMode::Yuma, false);
    let miner = fake.client(hot(4)); // UID 3, no permit
    let refused = miner.set_weights(NETUID, &row(ConsensusMode::Yuma)).await;
    let no_permit = Refusal::Module("SubtensorModule.NeuronNoValidatorPermit".into());
    assert_eq!(refused, Err(ClientError::Refused(no_permit.clone())));
    fake.set_mode(ConsensusMode::Yuma, true);
    let round = miner.drand_round().await.unwrap();
    assert_eq!(
        miner.commit_row(NETUID, &row(ConsensusMode::Yuma), round).await,
        Err(ClientError::Refused(no_permit))
    );
}

#[tokio::test]
async fn a_row_naming_an_unregistered_uid_is_refused_and_a_commit_of_one_never_opens() {
    // Codex pass 4: the runtime refuses a row naming a UID that is not registered.
    let fake = chain(ConsensusMode::Yuma, false);
    let ours = fake.client(hot(2));
    let bad =
        WeightRow::for_mode(ConsensusMode::Yuma, vec![(Uid::new(999), 65_535)], (Uid::new(0), 1))
            .unwrap();
    let invalid = Refusal::Module("SubtensorModule.UidVecContainInvalidOne".into());
    assert_eq!(ours.set_weights(NETUID, &bad).await, Err(ClientError::Refused(invalid)));
    assert!(ours.weights(NETUID, Uid::new(1)).await.unwrap().is_empty(), "nothing stored");
    // Encrypted, it cannot be checked at commit time: it is dropped when opened, with no event.
    fake.set_mode(ConsensusMode::Yuma, true);
    let round = ours.drand_round().await.unwrap();
    ours.commit_row(NETUID, &bad, round).await.unwrap();
    fake.advance(fake.blocks_to_epoch());
    let epoch = ours.subnet(NETUID).await.unwrap().last_epoch_block;
    assert!(fake.events_at(epoch).is_empty());
    assert!(ours.weights(NETUID, Uid::new(1)).await.unwrap().is_empty());
}

#[tokio::test]
async fn an_epoch_pays_the_pool_by_the_counting_row_into_hotkey_alpha_and_burns_the_owner_uid() {
    // The signer settles against `TotalHotkeyAlpha` changes across the epoch block (experiment B):
    // the fake pays `pool x w / sum(w)` there, and a UID of the owner's coldkey is burned.
    let mut subnet_neurons =
        vec![neuron(0, 0, false), neuron(1, 10_000, true), neuron(3, 0, false)];
    subnet_neurons[0].coldkey = Coldkey::from_public_key([1; 32]);
    let fake = FakeChain::new(FakeSubnet {
        runtime: RUNTIME,
        params: SubnetParams {
            netuid: NETUID,
            tempo: 40,
            mode: ConsensusMode::Null,
            commit_reveal: false,
            weights_rate_limit: 0,
            activity_cutoff_blocks: sn46_chain::activity_cutoff_blocks(13_889, 40),
            last_epoch_block: Block::new(1_000),
            reveal_period_epochs: 1,
            version_key: 0,
        },
        owner_coldkey: Coldkey::from_public_key([1; 32]),
        neurons: subnet_neurons,
        emission_per_block: 410,
    });
    let ours = fake.client(hot(2));
    let row = WeightRow::for_mode(
        ConsensusMode::Null,
        vec![(Uid::new(3), 65_535)],
        (Uid::new(0), 20_000),
    )
    .unwrap();
    ours.set_weights(NETUID, &row).await.unwrap();
    let before = ours.head().await.unwrap().block;
    let to_epoch = fake.blocks_to_epoch();
    fake.advance(to_epoch);
    let epoch = ours.subnet(NETUID).await.unwrap().last_epoch_block;
    let pool = ours.pending_server_emission_at(NETUID, Block::new(epoch.get() - 1)).await.unwrap();
    assert_eq!(pool, 410 * 39, "collected every block since the last epoch");
    let miner_before = ours.hotkey_alpha_at(NETUID, &hot(4), before).await.unwrap();
    let miner_after = ours.hotkey_alpha_at(NETUID, &hot(4), epoch).await.unwrap();
    let pool_at_epoch = 410 * 40;
    assert_eq!(miner_after - miner_before, pool_at_epoch * 65_535 / 85_535);
    let owner_credit = ours.hotkey_alpha_at(NETUID, &hot(1), epoch).await.unwrap();
    assert_eq!(owner_credit, 0, "the owner's UID is burned, not credited");
    let graph = ours.metagraph_at(NETUID, before).await.unwrap();
    assert_eq!(graph.block, before);
}

#[tokio::test]
async fn a_row_revealed_at_a_boundary_is_the_row_that_boundary_pays() {
    let fake = chain(ConsensusMode::Null, true);
    fake.set_tempo(360);
    fake.advance(fake.blocks_to_epoch());
    fake.advance(2);
    let ours = fake.client(hot(2));
    let row =
        WeightRow::for_mode(ConsensusMode::Null, vec![(Uid::new(3), 65_535)], (Uid::new(0), 10))
            .unwrap();
    sn46_chain::commit_for_next_boundary(&ours, NETUID, &row).await.unwrap();
    fake.advance(fake.blocks_to_epoch());
    let epoch = ours.subnet(NETUID).await.unwrap().last_epoch_block;
    let before = ours.hotkey_alpha_at(NETUID, &hot(4), Block::new(epoch.get() - 1)).await.unwrap();
    let after = ours.hotkey_alpha_at(NETUID, &hot(4), epoch).await.unwrap();
    assert!(after > before, "the revealed row paid at its own boundary");
}

#[tokio::test]
async fn a_reveal_that_lands_after_its_epoch_pays_at_the_next_one() {
    // The DO localnet (1 Dec): the epoch at 1697729 ran by the old row, the reveal was in 1697730.
    let fake = chain(ConsensusMode::Null, true);
    fake.set_tempo(360);
    fake.set_reveal_lag(1);
    fake.advance(fake.blocks_to_epoch());
    fake.advance(2);
    let ours = fake.client(hot(2));
    let row =
        WeightRow::for_mode(ConsensusMode::Null, vec![(Uid::new(3), 65_535)], (Uid::new(0), 10))
            .unwrap();
    let committed = sn46_chain::commit_for_next_boundary(&ours, NETUID, &row).await.unwrap();
    fake.advance(fake.blocks_to_epoch());
    let epoch = ours.subnet(NETUID).await.unwrap().last_epoch_block;
    let chain = ours.clone();
    let paid = move |b: Block| {
        let chain = chain.clone();
        async move {
            let before = Block::new(b.get() - 1);
            let earlier = chain.hotkey_alpha_at(NETUID, &hot(4), before).await.unwrap();
            chain.hotkey_alpha_at(NETUID, &hot(4), b).await.unwrap() > earlier
        }
    };
    assert!(!paid(epoch).await, "the epoch ran by the old row");
    fake.advance(sn46_chain::REVEAL_LAG_MAX);
    let revealed = sn46_chain::confirm_reveal(&ours, NETUID, &hot(2), &committed).await.unwrap();
    assert_eq!(revealed.get(), epoch.get() + 1);
    fake.advance(fake.blocks_to_epoch());
    let next = ours.subnet(NETUID).await.unwrap().last_epoch_block;
    assert_eq!(sn46_chain::first_epoch_from(&ours, NETUID, revealed).await.unwrap(), Some(next));
    assert!(paid(next).await, "the revealed row paid at the next epoch");
}
