//! The watchdog (PRD P6): with the primary silent, it writes the burn row near the end of the
//! epoch, set in mode B and committed in mode A; it stays quiet while the primary writes in this
//! epoch or the one before, and burns within `dead_man_bound_blocks` of the primary's last write.

#[path = "../../sn46-audit/tests/common/mod.rs"]
mod common;

use common::{NETUID, VALIDATOR, chain};
use sn46_chain::ChainClient;
use sn46_signer::watchdog::{Watch, dead_man_bound_blocks, margin, watch, watch_with};
use sn46_types::epoch::{ConsensusMode, WeightRow};
use sn46_types::ids::{Hotkey, Uid};

#[tokio::test]
async fn a_silent_primary_gets_the_burn_row_near_the_end_of_the_epoch_in_mode_b() {
    let fake = chain(ConsensusMode::Null, false);
    let dog = fake.client(Hotkey::from_public_key(VALIDATOR));
    let ours = Hotkey::from_public_key(VALIDATOR);
    let burn_uid = Uid::new(0);
    fake.advance(fake.blocks_to_epoch());
    fake.advance(1);
    assert!(matches!(watch(&dog, NETUID, burn_uid, &ours).await.unwrap(), Watch::Quiet { .. }));
    // Near the end of the epoch with nothing written since it began: burn.
    fake.advance(fake.blocks_to_epoch() - margin(40));
    assert!(matches!(watch(&dog, NETUID, burn_uid, &ours).await.unwrap(), Watch::Burned { .. }));
    let burn = WeightRow::all_burn(ConsensusMode::Null, burn_uid);
    assert_eq!(dog.weights(NETUID, Uid::new(1)).await.unwrap(), burn.stored());
    // The next epoch the primary writes early: the watchdog stays quiet to the end.
    fake.advance(fake.blocks_to_epoch());
    fake.advance(1);
    dog.set_weights(NETUID, &burn).await.unwrap();
    fake.advance(fake.blocks_to_epoch() - 1);
    assert!(matches!(watch(&dog, NETUID, burn_uid, &ours).await.unwrap(), Watch::Quiet { .. }));
}

#[tokio::test]
async fn in_mode_a_the_watchdog_commits_the_burn_row_and_the_chain_reveals_it() {
    let fake = chain(ConsensusMode::Yuma, true);
    fake.set_tempo(360);
    fake.advance(fake.blocks_to_epoch());
    fake.advance(1);
    let dog = fake.client(Hotkey::from_public_key(VALIDATOR));
    let ours = Hotkey::from_public_key(VALIDATOR);
    fake.advance(fake.blocks_to_epoch() - margin(360));
    let burned = watch(&dog, NETUID, Uid::new(0), &ours).await.unwrap();
    assert!(matches!(burned, Watch::Burned { .. }), "{burned:?}");
    fake.advance(fake.blocks_to_epoch());
    let stored = dog.weights(NETUID, Uid::new(1)).await.unwrap();
    assert_eq!(stored, vec![(Uid::new(0), 65_535)]);
}

#[tokio::test]
async fn a_late_reveal_keeps_the_watchdog_quiet_one_epoch_then_the_burn_row_follows() {
    let fake = chain(ConsensusMode::Yuma, true);
    fake.set_tempo(360);
    fake.set_reveal_lag(1);
    fake.advance(fake.blocks_to_epoch());
    fake.advance(1);
    let ours = Hotkey::from_public_key(VALIDATOR);
    let primary = fake.client(ours);
    // The primary commits a real row in this epoch, then dies.
    sn46_chain::commit_for_next_boundary(&primary, NETUID, &real_row()).await.unwrap();
    // Its reveal lands one block after the next boundary: the commit was one epoch ago.
    fake.advance(fake.blocks_to_epoch());
    fake.advance(2);
    fake.advance(fake.blocks_to_epoch() - margin(360));
    let dog = fake.client(ours);
    let seen = watch(&dog, NETUID, Uid::new(0), &ours).await.unwrap();
    assert!(matches!(seen, Watch::Quiet { .. }), "{seen:?}");
    // One epoch later the reveal is all there is: the primary is two epochs silent.
    fake.advance(fake.blocks_to_epoch());
    fake.advance(fake.blocks_to_epoch() - margin(360));
    let seen = watch(&dog, NETUID, Uid::new(0), &ours).await.unwrap();
    assert!(matches!(seen, Watch::Burned { .. }), "{seen:?}");
}

/// The DO run at tempo 10: a close waits for the previous reveal, so the primary commits a few
/// blocks after every other boundary and writes nothing in the epochs between. (The fake's blocks
/// are 310 ms, too short to choose a round at tempo 10, so the commit names the stored round; it
/// opens at the next boundary all the same.)
#[tokio::test]
async fn a_primary_committing_every_other_epoch_at_tempo_10_keeps_the_watchdog_quiet() {
    let fake = chain(ConsensusMode::Yuma, true);
    fake.set_tempo(TEMPO);
    fake.set_reveal_lag(1);
    fake.advance(fake.blocks_to_epoch());
    let ours = Hotkey::from_public_key(VALIDATOR);
    let primary = fake.client(ours);
    let dog = fake.client(ours);
    let mut boundaries = 0u32;
    for _ in 0..90 {
        if fake.blocks_to_epoch() == u64::from(TEMPO) {
            boundaries += 1;
        }
        if fake.blocks_to_epoch() == u64::from(TEMPO) - 2 && boundaries % 2 == 1 {
            let round = primary.drand_round_at(primary.tip().await.unwrap().block).await.unwrap();
            primary.commit_row(NETUID, &real_row(), round).await.unwrap();
        }
        // A burn attempt fails here (too late to commit in the fake): any `Err` is one.
        let seen = watch(&dog, NETUID, Uid::new(0), &ours).await;
        assert!(matches!(seen, Ok(Watch::Quiet { .. })), "boundary {boundaries}: {seen:?}");
        fake.advance(1);
    }
    assert!(boundaries >= 8, "the walk crossed {boundaries} boundaries");
}

/// D11 in mode B at tempo 10: a killed primary is replaced by the burn row within
/// `dead_man_bound_blocks`, in the second epoch after its last row.
#[tokio::test]
async fn a_dead_primary_gets_the_burn_row_within_the_bound_at_tempo_10() {
    let fake = chain(ConsensusMode::Null, false);
    fake.set_tempo(TEMPO);
    fake.advance(fake.blocks_to_epoch() + 2);
    let ours = Hotkey::from_public_key(VALIDATOR);
    fake.client(ours).set_weights(NETUID, &real_row_in(ConsensusMode::Null)).await.unwrap();
    // Mode B: the real row pays at the next boundary once, never at a second (release review
    // P1-1): the primary re-stores burn after every boundary, so one silent epoch is a dead one.
    first_burn_within_the_bound(&fake, TEMPO, 1).await;
    let burn = WeightRow::all_burn(ConsensusMode::Null, Uid::new(0));
    assert_eq!(fake.client(ours).weights(NETUID, Uid::new(1)).await.unwrap(), burn.stored());
}

/// D11 in mode A (the fake commits from tempo 360 up): the same bound, and the committed burn
/// row is revealed at the next boundary.
#[tokio::test]
async fn a_dead_primary_gets_the_burn_row_within_the_bound_in_mode_a() {
    let fake = chain(ConsensusMode::Yuma, true);
    fake.set_tempo(360);
    fake.set_reveal_lag(1);
    fake.advance(fake.blocks_to_epoch() + 2);
    let ours = Hotkey::from_public_key(VALIDATOR);
    sn46_chain::commit_for_next_boundary(&fake.client(ours), NETUID, &real_row()).await.unwrap();
    first_burn_within_the_bound(&fake, 360, 2).await;
    fake.advance(fake.blocks_to_epoch() + 1);
    let stored = fake.client(ours).weights(NETUID, Uid::new(1)).await.unwrap();
    assert_eq!(stored, vec![(Uid::new(0), 65_535)]);
}

const TEMPO: u16 = 10;

/// Walks block by block from the primary's last write (now) to the watchdog's burn, and checks
/// it came after exactly `boundaries_before` boundaries and within the bound.
async fn first_burn_within_the_bound(
    fake: &sn46_chain::fake::FakeChain,
    tempo: u16,
    boundaries_before: u32,
) {
    let ours = Hotkey::from_public_key(VALIDATOR);
    let dog = fake.client(ours);
    let last_write = dog.tip().await.unwrap().block.get();
    let mut boundaries = 0u32;
    for _ in 0..=dead_man_bound_blocks(tempo) {
        let seen = watch(&dog, NETUID, Uid::new(0), &ours).await.unwrap();
        if let Watch::Burned { head, .. } = seen {
            let silent = head.get() - last_write;
            assert!(silent <= dead_man_bound_blocks(tempo), "burned {silent} blocks after");
            assert_eq!(boundaries, boundaries_before, "burned after {silent} blocks");
            return;
        }
        fake.advance(1);
        if fake.blocks_to_epoch() == u64::from(tempo) {
            boundaries += 1;
        }
    }
    panic!("no burn row within {} blocks", dead_man_bound_blocks(tempo));
}

fn real_row() -> WeightRow {
    real_row_in(ConsensusMode::Yuma)
}

fn real_row_in(mode: ConsensusMode) -> WeightRow {
    WeightRow::for_mode(mode, vec![(Uid::new(5), 65_535)], (Uid::new(0), 1)).unwrap()
}

#[tokio::test]
async fn the_owner_hotkey_watchdog_burns_on_its_own_uid() {
    // SN46: the validator is the subnet owner hotkey and the burn UID is its own (v1 burns with
    // `Weights[46][238] = [(238, 65535)]`); the chain keeps that self-weight and burns it.
    let fake = chain(ConsensusMode::Null, false);
    let ours = Hotkey::from_public_key(VALIDATOR);
    fake.set_owner_hotkey(Some(ours));
    let dog = fake.client(ours);
    let burn_uid = Uid::new(1);
    fake.advance(fake.blocks_to_epoch());
    fake.advance(fake.blocks_to_epoch() - margin(40));
    assert!(matches!(watch(&dog, NETUID, burn_uid, &ours).await.unwrap(), Watch::Burned { .. }));
    assert_eq!(dog.weights(NETUID, Uid::new(1)).await.unwrap(), vec![(Uid::new(1), 65_535)]);
    // Not the owner hotkey: the same burn UID is refused, nothing written.
    let other = chain(ConsensusMode::Null, false);
    let dog = other.client(ours);
    other.advance(other.blocks_to_epoch());
    other.advance(other.blocks_to_epoch() - margin(40));
    assert!(watch(&dog, NETUID, burn_uid, &ours).await.is_err());
    assert!(dog.weights(NETUID, Uid::new(1)).await.unwrap().is_empty());
}

#[tokio::test]
async fn a_remembered_uid_is_checked_against_the_metagraph_once_an_epoch_near_its_end() {
    // Control, 5 Dec: a metagraph read every check spent the public node's work budget; the
    // watchdog now remembers our UID, and checks it once per epoch near its end before it judges
    // the primary (a recycled UID must not pass for ours: Codex).
    let fake = chain(ConsensusMode::Null, false);
    let dog = fake.client(Hotkey::from_public_key(VALIDATOR));
    let ours = Hotkey::from_public_key(VALIDATOR);
    let burn_uid = Uid::new(0);
    fake.advance(fake.blocks_to_epoch());
    fake.advance(1);
    let mut known = None;
    let seen = watch_with(&dog, NETUID, burn_uid, &ours, &mut known).await.unwrap();
    assert!(matches!(seen, Watch::Quiet { .. }));
    assert_eq!(known.map(|(uid, _)| uid), Some(Uid::new(1)), "our UID is remembered");
    // Learnt early in the epoch, it is not yet confirmed for the epoch's end.
    assert_eq!(known.map(|(_, checked)| checked), Some(sn46_types::ids::Block::new(0)));
    // A wrong UID remembered from an earlier epoch, near the end of a silent one: corrected from
    // the metagraph before the primary is judged, then the burn with the right UID.
    known = Some((Uid::new(7), sn46_types::ids::Block::new(0)));
    fake.advance(fake.blocks_to_epoch() - margin(40));
    let seen = watch_with(&dog, NETUID, burn_uid, &ours, &mut known).await.unwrap();
    assert!(matches!(seen, Watch::Burned { .. }));
    assert_eq!(known.map(|(uid, _)| uid), Some(Uid::new(1)));
    let burn = WeightRow::all_burn(ConsensusMode::Null, burn_uid);
    assert_eq!(dog.weights(NETUID, Uid::new(1)).await.unwrap(), burn.stored());
}
