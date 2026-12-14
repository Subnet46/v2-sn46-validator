//! The burn row has one builder (`sn46_signer::burn::checked_row`): the check at start, the
//! gate's fallback, the cycle's owed burn and the watchdog write the same row for the same chain,
//! or all refuse it for the same reason.

mod world;

use sn46_chain::fake::FakeChain;
use sn46_chain::{ChainClient, ClientError};
use sn46_epoch::close::EpochConfig;
use sn46_payout::submit::SubmitRefusal;
use sn46_signer::SignerError;
use sn46_signer::burn::{BurnRefused, checked_row};
use sn46_signer::cycle::Faults;
use sn46_signer::cycle::report::Outcome;
use sn46_signer::gate::{Gate, Plan, plan};
use sn46_signer::start::{StartError, check_burn_uid};
use sn46_signer::watchdog::{Watch, margin, watch};
use sn46_types::epoch::{ConsensusMode, WeightRow};
use sn46_types::ids::{Hotkey, Uid};
use world::World;
use world::common::{self, NETUID, VALIDATOR, config};

/// A subnet and a burn UID for it.
#[derive(Debug, Clone, Copy)]
struct Case {
    mode_a: bool,
    burn_uid: u16,
    /// Our validator hotkey is the subnet owner hotkey.
    we_own: bool,
}

const fn ours() -> Hotkey {
    Hotkey::from_public_key(VALIDATOR)
}

/// The chain of `case`, one block into an epoch, our UID holding a row that pays the miner.
async fn chain(case: Case) -> FakeChain {
    let mode = if case.mode_a { ConsensusMode::Yuma } else { ConsensusMode::Null };
    let fake = common::chain(mode, false);
    if case.we_own {
        fake.set_owner_hotkey(Some(ours()));
    }
    let real = WeightRow::for_mode(mode, vec![(Uid::new(5), 65_535)], (Uid::new(0), 1)).unwrap();
    fake.client(ours()).set_weights(NETUID, &real).await.unwrap();
    fake.set_mode(mode, case.mode_a);
    if case.mode_a {
        // An epoch long enough for drand's margins.
        fake.set_tempo(360);
    }
    fake.advance(fake.blocks_to_epoch());
    fake.advance(6);
    fake
}

/// Our row once whatever was written has taken effect: a commit is revealed at the boundary.
async fn row_after(fake: &FakeChain, case: Case) -> Vec<(Uid, u16)> {
    if case.mode_a {
        fake.advance(fake.blocks_to_epoch());
        fake.advance(1);
    }
    fake.client(ours()).weights(NETUID, Uid::new(1)).await.unwrap()
}

/// What the check at start says of the burn UID.
async fn at_start(case: Case) -> Result<(), BurnRefused> {
    let fake = chain(case).await;
    match check_burn_uid(&fake.client(ours()), NETUID, Uid::new(case.burn_uid), &ours()).await {
        Ok(()) => Ok(()),
        Err(StartError::BurnUid { uid, why }) => {
            assert_eq!(uid, case.burn_uid);
            Err(BurnRefused::Check(why))
        }
        Err(other) => panic!("{case:?}: {other}"),
    }
}

/// The row the gate falls back to when the audit did not pass.
async fn by_the_gate(case: Case) -> Result<WeightRow, BurnRefused> {
    let fake = chain(case).await;
    let client = fake.client(ours());
    let params = client.subnet(NETUID).await.unwrap();
    let graph = client.metagraph(NETUID).await.unwrap();
    let metagraph = sn46_epoch::view::payout_metagraph(&graph).unwrap();
    let audited = WeightRow::for_mode(params.mode, vec![(Uid::new(5), 65_535)], (Uid::new(0), 1));
    let gate = Gate {
        row: &audited.unwrap(),
        audited_ok: false,
        mode: params.mode,
        commit_reveal: params.commit_reveal,
        burn_uid: Uid::new(case.burn_uid),
        metagraph: &metagraph,
        chain: &graph,
        ours: ours(),
        payees: &[],
    };
    plan(&gate).map(|plan| match plan {
        Plan::Burn { row, .. } => row,
        Plan::Real(_) => panic!("{case:?}: an unaudited row went through"),
    })
}

/// The row on chain after the cycle's first tick (a start owes the burn), or its refusal.
async fn by_the_cycle(case: Case) -> Result<Vec<(Uid, u16)>, BurnRefused> {
    let w = World::mem_on(chain(case).await);
    let before = w.our_row().await;
    let burn_uid = Uid::new(case.burn_uid);
    let mut p = w.primary_with(Faults::default(), EpochConfig { burn_uid, ..config() });
    let report = w.report(&mut p).await;
    match report.safety_burn.outcome {
        Outcome::Done => Ok(row_after(&w.fake, case).await),
        Outcome::Failed(failure) => {
            assert_eq!(row_after(&w.fake, case).await, before, "{case:?}: nothing was written");
            match failure.error {
                SignerError::BurnRefused(refused) => Err(refused),
                other => panic!("{case:?}: {other}"),
            }
        }
        other => panic!("{case:?}: {other:?}"),
    }
}

/// The row on chain after the watchdog found the primary silent near the epoch's end.
async fn by_the_watchdog(case: Case) -> Result<Vec<(Uid, u16)>, ClientError> {
    let fake = chain(case).await;
    let dog = fake.client(ours());
    let before = dog.weights(NETUID, Uid::new(1)).await.unwrap();
    let tempo = dog.subnet(NETUID).await.unwrap().tempo;
    // The primary wrote nothing in the epoch before this one or in this one.
    fake.advance(fake.blocks_to_epoch());
    fake.advance(fake.blocks_to_epoch() - margin(tempo));
    match watch(&dog, NETUID, Uid::new(case.burn_uid), &ours()).await {
        Ok(Watch::Burned { .. }) => Ok(row_after(&fake, case).await),
        Ok(quiet) => panic!("{case:?}: {quiet:?}"),
        Err(e) => {
            assert_eq!(row_after(&fake, case).await, before, "{case:?}: nothing was written");
            Err(e)
        }
    }
}

#[tokio::test]
async fn the_four_burn_writers_build_one_row() {
    let cases = [(0, false), (5, false), (1, false), (1, true), (0, true)];
    for (case, mode_a) in cases.into_iter().flat_map(|c| [(c, false), (c, true)]) {
        let case = Case { mode_a, burn_uid: case.0, we_own: case.1 };
        let fake = chain(case).await;
        let client = fake.client(ours());
        let mode = client.subnet(NETUID).await.unwrap().mode;
        let graph = client.metagraph(NETUID).await.unwrap();
        let one = checked_row(mode, Uid::new(case.burn_uid), &graph, &ours());
        let stored = one.clone().map(|row| row.stored());
        assert_eq!(at_start(case).await, one.clone().map(|_| ()), "{case:?}: at start");
        assert_eq!(by_the_gate(case).await, one, "{case:?}: the gate");
        assert_eq!(by_the_cycle(case).await, stored, "{case:?}: the cycle");
        let refused = ClientError::Decode("the burn row is refused by the P8 checks");
        let dog = stored.clone().map_err(|_| refused);
        assert_eq!(by_the_watchdog(case).await, dog, "{case:?}: the watchdog");
        // The row, where there is one, weights the burn UID alone.
        if let Ok(stored) = stored {
            assert_eq!(stored, vec![(Uid::new(case.burn_uid), 65_535)], "{case:?}");
        }
    }
    // The refusals the cases above went through are the two the P8 checks know for a burn row.
    let refusal = |burn_uid| async move {
        at_start(Case { mode_a: false, burn_uid, we_own: false }).await.unwrap_err()
    };
    assert_eq!(refusal(5).await, BurnRefused::Check(SubmitRefusal::BurnUidNotOwner));
    assert_eq!(refusal(1).await, BurnRefused::Check(SubmitRefusal::BurnUidIsSubmitter));
}
