//! The checks before the first tick: the signer and the watchdog start only with the configured
//! hotkey, registered on the subnet with a validator permit; a chain out of reach is the only
//! failure a later start can get past by itself.

#[path = "../../sn46-audit/tests/common/mod.rs"]
mod common;

use common::{NETUID, VALIDATOR, chain};
use sn46_chain::ClientError;
use sn46_signer::start::{StartError, check_burn_uid, check_hotkey};
use sn46_types::epoch::ConsensusMode;
use sn46_types::ids::{Hotkey, Netuid, Uid};

#[tokio::test]
async fn a_registered_validator_with_a_permit_starts() {
    let fake = chain(ConsensusMode::Yuma, true);
    let ours = Hotkey::from_public_key(VALIDATOR);
    let client = fake.client(ours);
    assert_eq!(check_hotkey(&client, NETUID, &ours, &ours).await, Ok(Uid::new(1)));
}

#[tokio::test]
async fn every_other_hotkey_or_subnet_is_refused_for_the_operator_to_fix() {
    let fake = chain(ConsensusMode::Yuma, true);
    let ours = Hotkey::from_public_key(VALIDATOR);
    let client = fake.client(ours);
    let stranger = Hotkey::from_public_key([99; 32]);
    let owner = Hotkey::from_public_key([10; 32]);
    let refusals = [
        check_hotkey(&client, NETUID, &ours, &stranger).await,
        check_hotkey(&client, NETUID, &stranger, &stranger).await,
        check_hotkey(&client, NETUID, &owner, &owner).await,
        check_hotkey(&client, Netuid::new(200), &ours, &ours).await,
    ];
    assert!(matches!(refusals[0], Err(StartError::OtherHotkey { .. })));
    assert!(matches!(refusals[1], Err(StartError::NotRegistered { netuid: 9, .. })));
    assert!(matches!(refusals[2], Err(StartError::NoPermit { uid: 0, netuid: 9, .. })));
    assert!(matches!(refusals[3], Err(StartError::NoSubnet(200))));
    for refused in refusals {
        assert!(!refused.unwrap_err().passes(), "the operator's to fix: no restart loop");
    }
}

#[tokio::test]
async fn a_chain_out_of_reach_is_retried_later() {
    let fake = chain(ConsensusMode::Null, false);
    let ours = Hotkey::from_public_key(VALIDATOR);
    let client = fake.client(ours);
    fake.set_available(false);
    let down = check_hotkey(&client, NETUID, &ours, &ours).await.unwrap_err();
    assert_eq!(down, StartError::Chain(ClientError::Unavailable));
    assert!(down.passes());
}

#[tokio::test]
async fn the_burn_uid_is_checked_at_start_and_may_be_ours_only_as_the_owner_hotkey() {
    // SN46 (2 Dec): the validator hotkey is the subnet owner hotkey, and its UID the burn UID.
    let fake = chain(ConsensusMode::Null, false);
    let ours = Hotkey::from_public_key(VALIDATOR);
    let client = fake.client(ours);
    assert_eq!(check_burn_uid(&client, NETUID, Uid::new(0), &ours).await, Ok(()));
    let mine = check_burn_uid(&client, NETUID, Uid::new(1), &ours).await.unwrap_err();
    assert!(matches!(mine, StartError::BurnUid { uid: 1, .. }), "{mine}");
    assert!(!mine.passes(), "exit 78: the operator's to fix");
    let miner = check_burn_uid(&client, NETUID, Uid::new(5), &ours).await.unwrap_err();
    assert!(matches!(miner, StartError::BurnUid { uid: 5, .. }), "a miner's UID pays the miner");
    fake.set_owner_hotkey(Some(ours));
    assert_eq!(check_burn_uid(&client, NETUID, Uid::new(1), &ours).await, Ok(()));
}

#[test]
fn a_lost_connection_counts_as_an_outage_wherever_the_read_failed() {
    // A stuck head is `Unavailable` (sn46-chain's head watch); inside an epoch read (the paying
    // boundary, the credits) it comes wrapped, and must still get the connection made anew.
    use sn46_signer::SignerError;
    let lost = ClientError::Unavailable;
    assert!(SignerError::Chain(lost.clone()).is_outage());
    assert!(SignerError::Epoch(sn46_epoch::EpochError::Chain(lost)).is_outage());
    assert!(!SignerError::Chain(ClientError::NoNeuron).is_outage());
    assert!(!SignerError::TimedOut { what: "settlement" }.is_outage());
}
