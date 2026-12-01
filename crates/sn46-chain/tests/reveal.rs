//! Commit-reveal: the round comes from the chain's clock, the payload is bittensor-drand's, and a
//! commit counts only once its reveal event is seen.

use sn46_chain::blocks_to_boundary;
use sn46_chain::fake::{FakeChain, FakeSubnet};
use sn46_chain::reveal::{Timing, choose_round, encrypt, payload};
use sn46_chain::{
    ChainClient, ClientError, Head, Neuron, Runtime, SubnetParams, commit_for_next_boundary,
    confirm_reveal,
};
use sn46_types::epoch::{ConsensusMode, WeightRow};
use sn46_types::ids::{Block, Coldkey, Hotkey, Netuid, Uid};

const NETUID: Netuid = Netuid::new(2);
const OURS: Hotkey = Hotkey::from_public_key([2; 32]);

fn head(block: u64, ms: u64) -> Head {
    Head { block: Block::new(block), timestamp_ms: ms }
}

#[test]
fn the_round_follows_the_chains_real_block_time_not_twelve_seconds() {
    // 0.31 s blocks, 40 blocks to the boundary: 12.4 s, 4 rounds, 2 kept as margin.
    let fast = Timing {
        stored_round: 1_000,
        blocks_to_boundary: 40,
        now: head(1_050, 325_500),
        earlier: head(1_000, 310_000),
    };
    assert_eq!(choose_round(fast), Some(1_002));
    // 12 s blocks, 360 blocks: 4,320 s, 1,440 rounds.
    let slow = Timing {
        stored_round: 1_000,
        blocks_to_boundary: 360,
        now: head(1_050, 600_000),
        earlier: head(1_000, 0),
    };
    assert_eq!(choose_round(slow), Some(1_000 + 1_440 - 2));
    // Too close to the boundary: no round is both secret now and stored in time.
    let close = Timing { blocks_to_boundary: 5, ..fast };
    assert_eq!(choose_round(close), None);
    // A clock that does not move, or no window, chooses nothing.
    assert_eq!(choose_round(Timing { earlier: fast.now, ..fast }), None);
}

#[test]
fn the_boundary_is_tempo_blocks_after_the_last_epoch() {
    // Observed on spec 497: epochs at 3,389, 3,449, 3,509 with tempo 60.
    assert_eq!(blocks_to_boundary(3_400, 3_389, 60), 49);
    assert_eq!(blocks_to_boundary(3_448, 3_389, 60), 1);
    assert_eq!(blocks_to_boundary(3_460, 3_389, 60), 1, "overdue: next block");
}

#[test]
fn the_payload_is_bittensor_drands_scale_layout() {
    let hotkey = Hotkey::from_public_key([9; 32]);
    let row =
        WeightRow::for_mode(ConsensusMode::Yuma, vec![(Uid::new(3), 65_535)], (Uid::new(0), 1))
            .unwrap();
    let bytes = payload(&hotkey, &row, 7);
    let mut want = vec![32 << 2];
    want.extend_from_slice(&[9; 32]);
    want.extend_from_slice(&[2 << 2, 0, 0, 3, 0]); // uids [0, 3]
    want.extend_from_slice(&[2 << 2, 1, 0, 0xff, 0xff]); // weights [1, 65535]
    want.extend_from_slice(&7u64.to_le_bytes());
    assert_eq!(bytes, want);
    // Encrypted to a round: never the plaintext, and fresh randomness each time.
    let a = encrypt(&bytes, 1_000).unwrap();
    let b = encrypt(&bytes, 1_000).unwrap();
    assert_ne!(a, b);
    assert!(!a.windows(32).any(|w| w == [9; 32]), "the hotkey is not visible in the commit");
}

fn chain() -> FakeChain {
    let neuron = |uid: u16, key: u8, stake| Neuron {
        uid: Uid::new(uid),
        hotkey: Hotkey::from_public_key([key; 32]),
        coldkey: Coldkey::from_public_key([key + 100; 32]),
        validator_permit: stake > 0,
        stake_rao: stake,
    };
    FakeChain::new(FakeSubnet {
        runtime: Runtime { spec_version: 497, metadata_hash: [0; 32] },
        params: SubnetParams {
            netuid: NETUID,
            tempo: 360,
            mode: ConsensusMode::Yuma,
            commit_reveal: true,
            weights_rate_limit: 0,
            activity_cutoff_blocks: 5_000,
            last_epoch_block: Block::new(1_000),
            reveal_period_epochs: 1,
            version_key: 0,
        },
        owner_coldkey: Coldkey::from_public_key([1; 32]),
        neurons: vec![neuron(0, 1, 0), neuron(1, 2, 10_000), neuron(3, 4, 0)],
        emission_per_block: 410,
    })
}

#[tokio::test]
async fn a_commit_for_the_next_boundary_is_confirmed_by_its_reveal() {
    let fake = chain();
    fake.advance(100);
    let ours = fake.client(OURS);
    let row = WeightRow::all_burn(ConsensusMode::Yuma, Uid::new(0));
    let committed = commit_for_next_boundary(&ours, NETUID, &row).await.unwrap();
    assert!(committed.round > ours.drand_round().await.unwrap());
    fake.advance(fake.blocks_to_epoch());
    assert_eq!(ours.subnet(NETUID).await.unwrap().last_epoch_block, committed.boundary);
    assert_eq!(confirm_reveal(&ours, NETUID, &OURS, &committed).await.map(drop), Ok(()));
    assert_eq!(ours.weights(NETUID, Uid::new(1)).await.unwrap(), row.stored());
}

#[tokio::test]
async fn a_commit_the_chain_cannot_open_in_time_is_not_revealed() {
    let fake = chain();
    fake.advance(100);
    let ours = fake.client(OURS);
    let row = WeightRow::all_burn(ConsensusMode::Yuma, Uid::new(0));
    let committed = commit_for_next_boundary(&ours, NETUID, &row).await.unwrap();
    fake.set_drand_lag(1_000); // the chain's drand store falls behind
    fake.advance(fake.blocks_to_epoch());
    // Pending until every block a late reveal may land in is on chain.
    assert_eq!(
        confirm_reveal(&ours, NETUID, &OURS, &committed).await,
        Err(ClientError::RevealPending)
    );
    fake.advance(sn46_chain::REVEAL_LAG_MAX);
    assert_eq!(
        confirm_reveal(&ours, NETUID, &OURS, &committed).await,
        Err(ClientError::NotRevealed)
    );
}

#[tokio::test]
async fn a_boundary_too_close_refuses_the_commit_instead_of_losing_it() {
    let fake = chain();
    fake.advance(100);
    fake.advance(fake.blocks_to_epoch() - 2);
    let ours = fake.client(OURS);
    let row = WeightRow::all_burn(ConsensusMode::Yuma, Uid::new(0));
    let refused = commit_for_next_boundary(&ours, NETUID, &row).await;
    assert_eq!(refused, Err(ClientError::TooLateToCommit));
}

/// A chain timestamp (ms) at which quicknet has just published `round`.
fn published_at(round: u64) -> u64 {
    (sn46_chain::reveal::QUICKNET_GENESIS_SECS + (round - 1) * 3) * 1_000
}

#[test]
fn a_round_already_published_is_never_chosen_when_the_chains_drand_lags() {
    // The chain has stored round 1,000, but quicknet is at 1,003 (three rounds of lag). The round
    // the boundary allows is 1,002: anyone could open the commit at once, so nothing is chosen.
    let earlier = head(1_000, published_at(1_003) - 15_500);
    let lagging = Timing {
        stored_round: 1_000,
        blocks_to_boundary: 40,
        now: head(1_050, published_at(1_003)),
        earlier,
    };
    assert_eq!(choose_round(lagging), None);
    // With enough time to the boundary, the round chosen is past what quicknet has published.
    let later = Timing { blocks_to_boundary: 200, ..lagging };
    let round = choose_round(later).unwrap();
    assert!(round > 1_003 + sn46_chain::reveal::PUBLISHED_MARGIN_ROUNDS, "{round}");
}

#[tokio::test]
async fn a_reveal_is_confirmed_at_its_own_boundary_even_when_asked_an_epoch_late() {
    let fake = chain();
    fake.advance(100);
    let ours = fake.client(OURS);
    let row = WeightRow::all_burn(ConsensusMode::Yuma, Uid::new(0));
    let committed = commit_for_next_boundary(&ours, NETUID, &row).await.unwrap();
    fake.advance(fake.blocks_to_epoch());
    fake.advance(fake.blocks_to_epoch()); // asked one epoch late
    assert_eq!(confirm_reveal(&ours, NETUID, &OURS, &committed).await.map(drop), Ok(()));
}

#[tokio::test]
async fn a_later_commits_reveal_does_not_confirm_an_earlier_one_that_failed() {
    let fake = chain();
    fake.advance(100);
    let ours = fake.client(OURS);
    let first = WeightRow::all_burn(ConsensusMode::Yuma, Uid::new(0));
    let failed = commit_for_next_boundary(&ours, NETUID, &first).await.unwrap();
    fake.set_drand_lag(1_000);
    fake.advance(fake.blocks_to_epoch()); // its round is not stored: no reveal
    fake.set_drand_lag(1);
    fake.advance(10);
    let second =
        WeightRow::for_mode(ConsensusMode::Yuma, vec![(Uid::new(3), 65_535)], (Uid::new(0), 1))
            .unwrap();
    let later = commit_for_next_boundary(&ours, NETUID, &second).await.unwrap();
    fake.advance(fake.blocks_to_epoch());
    assert_eq!(confirm_reveal(&ours, NETUID, &OURS, &later).await.map(drop), Ok(()));
    assert_eq!(confirm_reveal(&ours, NETUID, &OURS, &failed).await, Err(ClientError::NotRevealed));
}

#[tokio::test]
async fn a_finality_lag_never_lets_the_round_be_one_already_published() {
    // Codex pass 2: with the finalized head 80 blocks (24.8 s, about 8 rounds) behind the tip and
    // the boundary near, a round chosen from finalized reads is already public at the tip.
    let fake = chain();
    fake.advance(100);
    fake.set_finality_lag(80);
    fake.advance(fake.blocks_to_epoch() - 25);
    let ours = fake.client(OURS);
    let row = WeightRow::all_burn(ConsensusMode::Yuma, Uid::new(0));
    match commit_for_next_boundary(&ours, NETUID, &row).await {
        Err(ClientError::TooLateToCommit) => {}
        Ok(committed) => {
            let tip = ours.tip().await.unwrap();
            let public = sn46_chain::reveal::published_round(tip.timestamp_ms);
            assert!(
                committed.round > public,
                "round {} already public ({public})",
                committed.round
            );
        }
        Err(other) => panic!("{other:?}"),
    }
}

/// A client whose commit is included only after the chain crossed an epoch boundary.
struct Crossing {
    fake: FakeChain,
    inner: sn46_chain::fake::FakeClient,
}

impl ChainClient for Crossing {
    async fn runtime(&self) -> Result<Runtime, ClientError> {
        self.inner.runtime().await
    }
    async fn head(&self) -> Result<Head, ClientError> {
        self.inner.head().await
    }
    async fn tip(&self) -> Result<Head, ClientError> {
        self.inner.tip().await
    }
    async fn subnet(&self, n: Netuid) -> Result<SubnetParams, ClientError> {
        self.inner.subnet(n).await
    }
    async fn subnet_at(&self, n: Netuid, b: Block) -> Result<SubnetParams, ClientError> {
        self.inner.subnet_at(n, b).await
    }
    async fn last_epoch_at(&self, n: Netuid, b: Block) -> Result<Block, ClientError> {
        self.inner.last_epoch_at(n, b).await
    }
    async fn metagraph(&self, n: Netuid) -> Result<sn46_chain::Metagraph, ClientError> {
        self.inner.metagraph(n).await
    }
    async fn weights(&self, n: Netuid, u: Uid) -> Result<Vec<(Uid, u16)>, ClientError> {
        self.inner.weights(n, u).await
    }
    async fn pending_server_emission(&self, n: Netuid) -> Result<u64, ClientError> {
        self.inner.pending_server_emission(n).await
    }
    async fn drand_round(&self) -> Result<u64, ClientError> {
        self.inner.drand_round().await
    }
    async fn drand_round_at(&self, b: Block) -> Result<u64, ClientError> {
        self.inner.drand_round_at(b).await
    }
    async fn set_weights(
        &self,
        n: Netuid,
        r: &WeightRow,
    ) -> Result<sn46_chain::Landed, ClientError> {
        self.inner.set_weights(n, r).await
    }
    async fn timestamp_at(&self, b: Block) -> Result<u64, ClientError> {
        self.inner.timestamp_at(b).await
    }
    async fn commit_row(
        &self,
        n: Netuid,
        r: &WeightRow,
        round: u64,
    ) -> Result<sn46_chain::Landed, ClientError> {
        self.fake.advance(self.fake.blocks_to_epoch() + 2); // the submission crosses a boundary
        self.inner.commit_row(n, r, round).await
    }
    async fn revealed_row_at(
        &self,
        n: Netuid,
        who: &Hotkey,
        b: Block,
    ) -> Result<Option<Vec<(Uid, u16)>>, ClientError> {
        self.inner.revealed_row_at(n, who, b).await
    }
    async fn last_update(&self, n: Netuid, u: Uid) -> Result<Block, ClientError> {
        self.inner.last_update(n, u).await
    }
    async fn metagraph_at(
        &self,
        n: Netuid,
        b: Block,
    ) -> Result<sn46_chain::Metagraph, ClientError> {
        self.inner.metagraph_at(n, b).await
    }
    async fn pending_server_emission_at(&self, n: Netuid, b: Block) -> Result<u64, ClientError> {
        self.inner.pending_server_emission_at(n, b).await
    }
    async fn hotkey_alpha_at(
        &self,
        n: Netuid,
        h: &sn46_types::ids::Hotkey,
        b: Block,
    ) -> Result<u64, ClientError> {
        self.inner.hotkey_alpha_at(n, h, b).await
    }
}

#[tokio::test]
async fn the_reveal_boundary_comes_from_the_epoch_state_at_inclusion() {
    // Codex pass 2: a submission included after the boundary it was planned for is revealed at
    // the boundary after its inclusion, and confirmed there.
    let fake = chain();
    fake.advance(100);
    let ours = Crossing { fake: fake.clone(), inner: fake.client(OURS) };
    let row = WeightRow::all_burn(ConsensusMode::Yuma, Uid::new(0));
    let committed = commit_for_next_boundary(&ours, NETUID, &row).await.unwrap();
    let last = ours.subnet(NETUID).await.unwrap().last_epoch_block;
    assert_eq!(committed.boundary.get(), last.get() + 360, "the boundary after inclusion");
    fake.advance(fake.blocks_to_epoch());
    assert_eq!(confirm_reveal(&ours, NETUID, &OURS, &committed).await.map(drop), Ok(()));
}

#[tokio::test]
async fn a_reveal_period_other_than_one_epoch_is_refused_before_anything_is_sent() {
    // Codex pass 3: the round and the boundary are chosen for the next epoch only.
    let fake = chain();
    fake.advance(100);
    fake.set_reveal_period(2);
    let ours = fake.client(OURS);
    let row = WeightRow::all_burn(ConsensusMode::Yuma, Uid::new(0));
    let refused = commit_for_next_boundary(&ours, NETUID, &row).await;
    assert_eq!(refused, Err(ClientError::UnsupportedRevealPeriod { epochs: 2 }));
}

#[tokio::test]
async fn a_deferred_epoch_is_followed_however_late_it_runs() {
    // Codex pass 5: with many subnets due in one block an epoch can run several blocks after its
    // boundary; the reveal is judged at the epoch that actually ran.
    let fake = chain();
    fake.advance(100);
    let ours = fake.client(OURS);
    let row = WeightRow::all_burn(ConsensusMode::Yuma, Uid::new(0));
    let committed = commit_for_next_boundary(&ours, NETUID, &row).await.unwrap();
    fake.defer_next_epoch(6);
    fake.advance(fake.blocks_to_epoch() + 4); // past a 3-block window, before the epoch runs
    assert_eq!(
        confirm_reveal(&ours, NETUID, &OURS, &committed).await,
        Err(ClientError::RevealPending)
    );
    fake.advance(3);
    assert_eq!(confirm_reveal(&ours, NETUID, &OURS, &committed).await.map(drop), Ok(()));
}

#[tokio::test]
async fn a_finality_lag_changes_what_clients_see_not_what_the_epoch_opens() {
    // Codex pass 3: the fake's epoch must open commits with the drand state of its own block.
    let fake = chain();
    fake.advance(100);
    fake.set_finality_lag(80);
    let ours = fake.client(OURS);
    let row = WeightRow::all_burn(ConsensusMode::Yuma, Uid::new(0));
    let committed = commit_for_next_boundary(&ours, NETUID, &row).await.unwrap();
    fake.advance(fake.blocks_to_epoch() + 85); // the finalized head passes the boundary too
    assert_eq!(confirm_reveal(&ours, NETUID, &OURS, &committed).await.map(drop), Ok(()));
}

#[tokio::test]
async fn a_tempo_change_seen_at_the_tip_times_the_commit() {
    // Codex pass 5: the tempo and the epoch state are read at the same block (the tip); a tempo
    // shortened at the tip but not yet finalized must not leave the round for the old boundary.
    let fake = chain();
    fake.advance(100);
    fake.set_finality_lag(80);
    fake.advance(40);
    fake.set_tempo(300); // from 360: the next epoch is due 60 blocks sooner
    let ours = fake.client(OURS);
    let row = WeightRow::all_burn(ConsensusMode::Yuma, Uid::new(0));
    let committed = commit_for_next_boundary(&ours, NETUID, &row).await.unwrap();
    fake.advance(fake.blocks_to_epoch() + 85);
    assert_eq!(confirm_reveal(&ours, NETUID, &OURS, &committed).await.map(drop), Ok(()));
}
