//! The watchdog (PRD P6): with the primary silent, it writes the burn row near the end of the
//! epoch, set in mode B and committed in mode A; it stays quiet while the primary writes.

#[path = "../../sn46-audit/tests/common/mod.rs"]
mod common;

use common::{NETUID, VALIDATOR, chain};
use sn46_chain::ChainClient;
use sn46_signer::watchdog::{Watch, margin, watch};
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
async fn a_late_reveal_of_an_earlier_commit_does_not_keep_the_watchdog_quiet() {
    let fake = chain(ConsensusMode::Yuma, true);
    fake.set_tempo(360);
    fake.set_reveal_lag(1);
    fake.advance(fake.blocks_to_epoch());
    fake.advance(1);
    let ours = Hotkey::from_public_key(VALIDATOR);
    let primary = fake.client(ours);
    // The primary commits a real row in this epoch, then dies.
    let real =
        WeightRow::for_mode(ConsensusMode::Yuma, vec![(Uid::new(5), 65_535)], (Uid::new(0), 1))
            .unwrap();
    sn46_chain::commit_for_next_boundary(&primary, NETUID, &real).await.unwrap();
    // Its reveal lands one block after the next boundary; nothing else is written.
    fake.advance(fake.blocks_to_epoch());
    fake.advance(2);
    fake.advance(fake.blocks_to_epoch() - margin(360));
    let dog = fake.client(ours);
    let seen = watch(&dog, NETUID, Uid::new(0), &ours).await.unwrap();
    assert!(matches!(seen, Watch::Burned { .. }), "{seen:?}");
}
