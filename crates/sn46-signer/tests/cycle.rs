//! The primary through whole epochs on the fake chain and a real ledger database (PRD P6 mode B
//! tests): work of N paid by the row set during N+1 with the miner weighted, the burn row put back
//! after the payout, settled against what the chain credited; a forced audit failure sends burn
//! and the miner's claim is carried; a corrupted read-back restores burn.

#[path = "../../sn46-audit/tests/common/mod.rs"]
mod common;

use common::{MINER, NETUID, TestDb, VALIDATOR, auditor_key, chain, config, signer_key};
use sn46_audit::{Outcome, Subject, audit_epoch, record_verdict};
use sn46_chain::ChainClient;
use sn46_chain::fake::{FakeChain, FakeClient};
use sn46_epoch::store::Store;
use sn46_log::Level;
use sn46_log::sink::Logger;
use sn46_signer::audit::Auditor;
use sn46_signer::primary::{Faults, Primary};
use sn46_signer::{Signer, SignerError};
use sn46_types::epoch::ConsensusMode;
use sn46_types::ids::{Hotkey, Uid};

/// The auditor in process, with its own handles and key.
struct InProcess {
    store: Store,
    chain: FakeClient,
    config: sn46_epoch::close::EpochConfig,
}

impl Auditor for InProcess {
    async fn audit(&self, key: i64, force_fail: bool) -> Result<(), SignerError> {
        let signer = signer_key().public_key();
        let mut outcome =
            audit_epoch(&self.store, &self.chain, &self.config, key, common::expected(&signer))
                .await
                .unwrap();
        if force_fail {
            outcome = Outcome::Fail { why: "forced", detail: "forced".into() };
        }
        let hash = self.store.summary_at(key).await.unwrap().unwrap().hash;
        record_verdict(&self.store, &auditor_key(), Subject { key, hash }, &outcome, 1)
            .await
            .unwrap();
        Ok(())
    }
}

fn primary(db: &TestDb, fake: &FakeChain, faults: Faults) -> Primary<FakeClient, InProcess> {
    primary_with(db, fake, faults, config())
}

fn primary_with(
    db: &TestDb,
    fake: &FakeChain,
    faults: Faults,
    config: sn46_epoch::close::EpochConfig,
) -> Primary<FakeClient, InProcess> {
    let client = fake.client(Hotkey::from_public_key(VALIDATOR));
    let signer = Signer {
        ledger: db.val_ledger.clone(),
        store: db.store.clone(),
        chain: client.clone(),
        config,
        key: signer_key(),
        auditor: auditor_key().public_key(),
        hotkey: Hotkey::from_public_key(VALIDATOR),
    };
    let (log, _writer) = Logger::start(std::io::sink(), Level::Info, 1_000).unwrap();
    let auditor = InProcess { store: db.audit_store.clone(), chain: client, config };
    Primary::new(signer, auditor, faults, common::quote(), log)
}

/// To the next boundary, ticking there; then through the rate limit, ticking.
async fn next_epoch(p: &mut Primary<FakeClient, InProcess>, fake: &FakeChain) {
    fake.advance(fake.blocks_to_epoch());
    p.tick().await.unwrap();
    fake.advance(6);
    p.tick().await.unwrap();
    fake.advance(6);
    p.tick().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn mode_b_pays_the_miner_for_its_work_then_burns_by_default_and_carries_on_failure() {
    let Some(db) = TestDb::new("mode_b_pays_the_miner").await else { return };
    let fake = chain(ConsensusMode::Null, false);
    let mut p = primary(&db, &fake, Faults::default());
    p.tick().await.unwrap(); // starts mid-epoch
    db.settle(1, &[(1, 1_000), (2, 1_200)]).await;
    next_epoch(&mut p, &fake).await; // closes the epoch with the work, sets the row
    let ours = fake.client(Hotkey::from_public_key(VALIDATOR));
    let stored = ours.weights(NETUID, Uid::new(1)).await.unwrap();
    assert!(stored.iter().any(|(uid, w)| *uid == Uid::new(5) && *w > 0), "{stored:?}");
    // The next boundary pays the row: settled against the credits, then burn goes back.
    fake.advance(fake.blocks_to_epoch());
    p.tick().await.unwrap();
    let settled = p.last_settlement().unwrap();
    let line = settled.lines.first().unwrap();
    assert_eq!(line.carried.claim.units().get(), 2_200);
    // Paid to within one weight step of the pool (40 alpha at 1,000,000 units: about 610 units),
    // the rest carried as dust (P2).
    let step = 40_000_000 / 65_535;
    let (applied, after) =
        (line.carried.applied.units().get(), line.carried.balance_after.units().get());
    assert_eq!(applied + after, 2_200, "{line:?}");
    assert!(after < step && line.credited.get() > 2_200 - step, "{line:?}");
    assert_eq!(ours.weights(NETUID, Uid::new(1)).await.unwrap(), vec![(Uid::new(0), 65_535)]);
    // A forced audit failure: the burn row is sent and the claim carried.
    p.faults.force_fail_audit = true;
    db.settle(3, &[(3, 1_000)]).await;
    fake.advance(6);
    p.tick().await.unwrap();
    fake.advance(fake.blocks_to_epoch());
    p.tick().await.unwrap();
    fake.advance(6);
    p.tick().await.unwrap();
    fake.advance(fake.blocks_to_epoch());
    p.tick().await.unwrap();
    let carried = p.last_settlement().unwrap().lines.first().unwrap().carried;
    assert_eq!(carried.applied.units().get(), 0, "nothing paid while the audit fails");
    assert!(carried.balance_after.units().get() >= 1_000, "the claim is carried: {carried:?}");
    db.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_corrupted_read_back_puts_the_burn_row_back() {
    let Some(db) = TestDb::new("a_corrupted_read_back_puts_burn_back").await else { return };
    let fake = chain(ConsensusMode::Null, false);
    let mut p = primary(&db, &fake, Faults { corrupt_readback: true, ..Faults::default() });
    p.tick().await.unwrap();
    db.settle(1, &[(1, 1_000)]).await;
    next_epoch(&mut p, &fake).await;
    let ours = fake.client(Hotkey::from_public_key(VALIDATOR));
    assert_eq!(ours.weights(NETUID, Uid::new(1)).await.unwrap(), vec![(Uid::new(0), 65_535)]);
    db.finish().await;
}

/// An auditor that never runs: the close is stored, the audit is not.
struct Broken;

impl Auditor for Broken {
    async fn audit(&self, _key: i64, _force_fail: bool) -> Result<(), SignerError> {
        Err(SignerError::Auditor("exited with 1".into()))
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_close_whose_audit_cannot_run_falls_back_to_the_burn_row() {
    let Some(db) = TestDb::new("a_close_whose_audit_cannot_run").await else { return };
    let fake = chain(ConsensusMode::Null, false);
    let ours = fake.client(Hotkey::from_public_key(VALIDATOR));
    // A real row was paying before: the fallback must replace it, not leave it.
    let real = sn46_types::epoch::WeightRow::for_mode(
        ConsensusMode::Null,
        vec![(Uid::new(5), 65_535)],
        (Uid::new(0), 1),
    )
    .unwrap();
    ours.set_weights(NETUID, &real).await.unwrap();
    let mut p = primary(&db, &fake, Faults::default());
    let signer = std::mem::replace(&mut p.signer, primary(&db, &fake, Faults::default()).signer);
    let (log, _w) = Logger::start(std::io::sink(), Level::Info, 1_000).unwrap();
    let mut broken = Primary::new(signer, Broken, Faults::default(), common::quote(), log);
    db.settle(1, &[(1, 1_000)]).await;
    fake.advance(6);
    let _ = broken.tick().await;
    fake.advance(fake.blocks_to_epoch());
    assert!(broken.tick().await.is_err(), "the audit failure is reported");
    fake.advance(6);
    let _ = broken.tick().await;
    assert_eq!(ours.weights(NETUID, Uid::new(1)).await.unwrap(), vec![(Uid::new(0), 65_535)]);
    db.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restarted_primary_settles_the_epoch_its_predecessor_left_unsettled() {
    let Some(db) = TestDb::new("a_restarted_primary_settles").await else { return };
    let fake = chain(ConsensusMode::Null, false);
    let mut first = primary(&db, &fake, Faults::default());
    first.tick().await.unwrap();
    db.settle(1, &[(1, 1_000)]).await;
    next_epoch(&mut first, &fake).await; // closed and sent, then the process dies
    let key = sn46_epoch::key_of(&first_summary_epoch(&db).await).unwrap();
    drop(first);
    let mut second = primary(&db, &fake, Faults::default());
    second.tick().await.unwrap(); // recovers the unsettled summary
    fake.advance(fake.blocks_to_epoch());
    second.tick().await.unwrap();
    assert!(db.store.settled(key).await.unwrap(), "the recovered epoch was settled");
    db.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn mode_b_a_restart_between_the_row_and_its_payout_keeps_the_row_and_pays_the_miner() {
    let Some(db) = TestDb::new("mode_b_restart_keeps_the_row").await else { return };
    let fake = chain(ConsensusMode::Null, false);
    let ours = fake.client(Hotkey::from_public_key(VALIDATOR));
    let mut first = primary(&db, &fake, Faults::default());
    first.tick().await.unwrap();
    db.settle(1, &[(1, 1_000), (2, 1_200)]).await;
    next_epoch(&mut first, &fake).await; // closed, audited, the real row set and read back
    let row = ours.weights(NETUID, Uid::new(1)).await.unwrap();
    assert!(row.iter().any(|(uid, w)| *uid == Uid::new(5) && *w > 0), "{row:?}");
    let key = sn46_epoch::key_of(&first_summary_epoch(&db).await).unwrap();
    drop(first); // killed before the boundary that pays the row
    let mut second = primary(&db, &fake, Faults::default());
    second.tick().await.unwrap();
    fake.advance(6); // past the weights rate limit: a burn owed would be written now
    second.tick().await.unwrap();
    assert_eq!(ours.weights(NETUID, Uid::new(1)).await.unwrap(), row, "the real row stays");
    fake.advance(fake.blocks_to_epoch());
    second.tick().await.unwrap();
    assert!(db.store.settled(key).await.unwrap());
    let line = *second.last_settlement().unwrap().lines.first().unwrap();
    assert_eq!(line.carried.claim.units().get(), 2_200);
    let step = 40_000_000 / 65_535;
    assert!(line.credited.get() > 2_200 - step, "the miner was paid for the epoch: {line:?}");
    // After the payout the burn row goes back, as without a restart.
    fake.advance(6);
    second.tick().await.unwrap();
    assert_eq!(ours.weights(NETUID, Uid::new(1)).await.unwrap(), vec![(Uid::new(0), 65_535)]);
    db.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn mode_b_a_restart_after_the_boundary_burns_the_row_left_from_the_epoch_before() {
    let Some(db) = TestDb::new("mode_b_restart_after_boundary").await else { return };
    let fake = chain(ConsensusMode::Null, false);
    let ours = fake.client(Hotkey::from_public_key(VALIDATOR));
    let mut first = primary(&db, &fake, Faults::default());
    first.tick().await.unwrap();
    db.settle(1, &[(1, 1_000)]).await;
    next_epoch(&mut first, &fake).await;
    drop(first);
    // The boundary that pays the row passes while no signer runs: the row must not pay again.
    fake.advance(fake.blocks_to_epoch());
    let mut second = primary(&db, &fake, Faults::default());
    second.tick().await.unwrap();
    fake.advance(6);
    second.tick().await.unwrap();
    assert_eq!(ours.weights(NETUID, Uid::new(1)).await.unwrap(), vec![(Uid::new(0), 65_535)]);
    db.finish().await;
}

async fn first_summary_epoch(db: &TestDb) -> sn46_types::ids::EpochId {
    let latest = db.store.summary_before(i64::MAX).await.unwrap().unwrap();
    sn46_types::epoch::EpochSummary::parse(&latest.bytes).unwrap().claim_epoch
}

#[test]
fn an_owed_burn_is_written_the_way_the_chain_takes_it_now() {
    use sn46_signer::primary::burn_owed;
    assert_eq!(burn_owed(false, true, false), (true, false), "commit owed, commit-reveal now off");
    assert_eq!(burn_owed(true, false, true), (false, true), "set owed, commit-reveal now on");
    assert_eq!(burn_owed(false, false, true), (false, false));
    assert_eq!(burn_owed(true, true, false), (true, false));
}

/// The auditor in process, whose process fails while `down` is set.
struct Flaky {
    down: std::sync::atomic::AtomicBool,
    inner: InProcess,
}

impl Auditor for Flaky {
    async fn audit(&self, key: i64, force_fail: bool) -> Result<(), SignerError> {
        if self.down.load(std::sync::atomic::Ordering::Acquire) {
            return Err(SignerError::Auditor("exited with 1".into()));
        }
        self.inner.audit(key, force_fail).await
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_close_whose_audit_process_failed_is_still_settled_and_later_closes_go_on() {
    let Some(db) = TestDb::new("a_close_whose_audit_failed_settles").await else { return };
    let fake = chain(ConsensusMode::Null, false);
    let base = primary(&db, &fake, Faults::default());
    let client = fake.client(Hotkey::from_public_key(VALIDATOR));
    let flaky = Flaky {
        down: std::sync::atomic::AtomicBool::new(true),
        inner: InProcess { store: db.audit_store.clone(), chain: client, config: config() },
    };
    let (log, _w) = Logger::start(std::io::sink(), Level::Info, 1_000).unwrap();
    let mut p = Primary::new(base.signer, flaky, Faults::default(), common::quote(), log);
    p.tick().await.unwrap();
    db.settle(1, &[(1, 1_000)]).await;
    fake.advance(fake.blocks_to_epoch());
    assert!(p.tick().await.is_err(), "the audit process failed");
    let first = sn46_epoch::key_of(&first_summary_epoch(&db).await).unwrap();
    p.auditor.down.store(false, std::sync::atomic::Ordering::Release);
    for _ in 0..3 {
        for step in [6, fake.blocks_to_epoch(), 6, 6] {
            fake.advance(step);
            let _ = p.tick().await;
        }
    }
    assert!(db.store.settled(first).await.unwrap(), "the failed-audit close was settled");
    db.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fallback_burn_row_naming_a_miner_is_never_written() {
    let Some(db) = TestDb::new("a_fallback_burn_naming_a_miner").await else { return };
    let fake = chain(ConsensusMode::Null, false);
    let mut p = primary(&db, &fake, Faults::default());
    // A misconfigured burn UID: a registered miner, not the owner's.
    p.signer.config.burn_uid = Uid::new(5);
    assert!(p.tick().await.is_err(), "the start-up burn is refused");
    fake.advance(6);
    let _ = p.tick().await;
    let ours = fake.client(Hotkey::from_public_key(VALIDATOR));
    let stored = ours.weights(NETUID, Uid::new(1)).await.unwrap();
    assert!(!stored.iter().any(|(uid, w)| *uid == Uid::new(5) && *w > 0), "{stored:?}");
    db.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_close_whose_sends_kept_failing_past_its_boundary_is_still_settled() {
    let Some(db) = TestDb::new("a_close_whose_sends_kept_failing").await else { return };
    let fake = chain(ConsensusMode::Null, false);
    let mut p = primary(&db, &fake, Faults::default());
    p.tick().await.unwrap();
    db.settle(1, &[(1, 1_000)]).await;
    // Every write refused for longer than an epoch.
    fake.set_rate_limit(10_000);
    fake.advance(fake.blocks_to_epoch());
    let _ = p.tick().await;
    let first = sn46_epoch::key_of(&first_summary_epoch(&db).await).unwrap();
    fake.advance(fake.blocks_to_epoch());
    let _ = p.tick().await;
    fake.set_rate_limit(1);
    for _ in 0..3 {
        fake.advance(6);
        let _ = p.tick().await;
        fake.advance(fake.blocks_to_epoch());
        let _ = p.tick().await;
    }
    assert!(db.store.settled(first).await.unwrap(), "the unsent close was settled");
    db.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restart_whose_recovery_fails_still_puts_the_burn_row_back() {
    let Some(db) = TestDb::new("a_restart_whose_recovery_fails").await else { return };
    let fake = chain(ConsensusMode::Null, false);
    let ours = fake.client(Hotkey::from_public_key(VALIDATOR));
    let real = sn46_types::epoch::WeightRow::for_mode(
        ConsensusMode::Null,
        vec![(Uid::new(5), 65_535)],
        (Uid::new(0), 1),
    )
    .unwrap();
    ours.set_weights(NETUID, &real).await.unwrap();
    let mut p = primary(&db, &fake, Faults::default());
    // The database goes away before the restart's recovery can read it.
    db.finish().await;
    fake.advance(6);
    assert!(p.tick().await.is_err(), "recovery failed");
    assert_eq!(ours.weights(NETUID, Uid::new(1)).await.unwrap(), vec![(Uid::new(0), 65_535)]);
}

/// The epoch block that paid the last settled row and the miner's alpha change across it.
async fn paid(fake: &FakeChain) -> (sn46_types::ids::Block, u64, u64) {
    let ours = fake.client(Hotkey::from_public_key(VALIDATOR));
    let at = ours.subnet(NETUID).await.unwrap().last_epoch_block;
    let before = sn46_types::ids::Block::new(at.get() - 1);
    let miner = Hotkey::from_public_key(MINER);
    let delta = ours.hotkey_alpha_at(NETUID, &miner, at).await.unwrap()
        - ours.hotkey_alpha_at(NETUID, &miner, before).await.unwrap();
    let incentive = ours.miner_emission_at(NETUID, at).await.unwrap().unwrap()[5];
    (at, delta, incentive)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_staked_miner_is_credited_its_row_share_not_its_stake_dividend() {
    // Issue 14: under Null every staked UID earns stake dividends; a miner that keeps its alpha
    // staked sees its `TotalHotkeyAlpha` rise by more than the row paid it. Only the row counts.
    let Some(db) = TestDb::new("a_staked_miner_is_credited_its_row_share").await else { return };
    let fake = chain(ConsensusMode::Null, false);
    fake.set_stake(Uid::new(5), 3_000_000);
    fake.set_dividend_per_epoch(5_000_000_000);
    let mut p = primary(&db, &fake, Faults::default());
    p.tick().await.unwrap();
    db.settle(1, &[(1, 1_000), (2, 1_200)]).await;
    next_epoch(&mut p, &fake).await;
    fake.advance(fake.blocks_to_epoch());
    p.tick().await.unwrap();
    let line = *p.last_settlement().unwrap().lines.first().unwrap();
    let (_, delta, incentive) = paid(&fake).await;
    assert!(delta > incentive + 1_000_000_000, "the alpha change holds the dividend: {delta}");
    let units = |rao: u64| sn46_payout::chain::value(rao, common::UNITS_PER_ALPHA);
    assert_eq!(line.credited, units(incentive), "credited is the row's share");
    assert!(units(delta).get() > 2_200 * 2, "the old reading would have credited the dividend");
    let step = 40_000_000 / 65_535;
    assert!(line.carried.balance_after.units().get() < step, "{line:?}");
    db.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_row_other_than_the_summarys_pays_nothing_toward_its_claims() {
    let Some(db) = TestDb::new("a_row_other_than_the_summarys").await else { return };
    let fake = chain(ConsensusMode::Null, false);
    let mut p = primary(&db, &fake, Faults::default());
    p.tick().await.unwrap();
    db.settle(1, &[(1, 1_000)]).await;
    next_epoch(&mut p, &fake).await;
    // Our hotkey stores another row before the boundary (a second writer of our key): it pays the
    // miner, but it is not the audited summary's row.
    let ours = fake.client(Hotkey::from_public_key(VALIDATOR));
    let other = sn46_types::epoch::WeightRow::for_mode(
        ConsensusMode::Null,
        vec![(Uid::new(5), 65_535)],
        (Uid::new(0), 1),
    )
    .unwrap();
    ours.set_weights(NETUID, &other).await.unwrap();
    fake.advance(fake.blocks_to_epoch());
    p.tick().await.unwrap();
    let (_, delta, incentive) = paid(&fake).await;
    assert!(incentive > 0 && delta == incentive, "the other row paid the miner");
    let line = *p.last_settlement().unwrap().lines.first().unwrap();
    assert_eq!(line.credited.get(), 0, "not our row: nothing credited, the claim carries");
    assert_eq!(line.carried.balance_after.units().get(), 1_000);
    db.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_owner_hotkey_validator_burns_on_its_own_uid_and_pays_the_miner() {
    // SN46 (2 Dec): our validator hotkey is the subnet owner hotkey, the burn UID its own. The
    // real row and the burn row both go out; the chain keeps the self-weight and burns it, and the
    // burn share is credited to nobody.
    let Some(db) = TestDb::new("the_owner_hotkey_validator_burns").await else { return };
    let fake = chain(ConsensusMode::Null, false);
    let ours = Hotkey::from_public_key(VALIDATOR);
    fake.set_owner_hotkey(Some(ours));
    let config = sn46_epoch::close::EpochConfig { burn_uid: Uid::new(1), ..config() };
    let mut p = primary_with(&db, &fake, Faults::default(), config);
    p.tick().await.unwrap();
    let client = fake.client(ours);
    assert_eq!(client.weights(NETUID, Uid::new(1)).await.unwrap(), vec![(Uid::new(1), 65_535)]);
    db.settle(1, &[(1, 1_000), (2, 1_200)]).await;
    next_epoch(&mut p, &fake).await;
    let row = client.weights(NETUID, Uid::new(1)).await.unwrap();
    assert!(row.iter().any(|(u, w)| *u == Uid::new(5) && *w > 0), "the real row landed: {row:?}");
    assert!(row.iter().any(|(u, w)| *u == Uid::new(1) && *w > 0), "its burn on us: {row:?}");
    fake.advance(fake.blocks_to_epoch());
    p.tick().await.unwrap();
    let line = *p.last_settlement().unwrap().lines.first().unwrap();
    let (at, _, incentive) = paid(&fake).await;
    let emitted = client.miner_emission_at(NETUID, at).await.unwrap().unwrap();
    assert!(emitted[1] > 0, "the chain kept the owner's self-weight");
    assert_eq!(client.hotkey_alpha_at(NETUID, &ours, at).await.unwrap(), 0, "and burned it");
    let units = |rao: u64| sn46_payout::chain::value(rao, common::UNITS_PER_ALPHA);
    assert_eq!(line.credited, units(incentive));
    assert_eq!(line.carried.claim.units().get(), 2_200);
    fake.advance(6);
    p.tick().await.unwrap();
    assert_eq!(client.weights(NETUID, Uid::new(1)).await.unwrap(), vec![(Uid::new(1), 65_535)]);
    db.finish().await;
}

/// Whether our stored row pays the miner's UID.
async fn pays_the_miner(fake: &FakeChain) -> bool {
    let ours = fake.client(Hotkey::from_public_key(VALIDATOR));
    let stored = ours.weights(NETUID, Uid::new(1)).await.unwrap();
    stored.iter().any(|(uid, w)| *uid == Uid::new(5) && *w > 0)
}

#[tokio::test(flavor = "multi_thread")]
async fn mode_b_on_finney_the_row_lands_after_the_boundary_burn_despite_an_unclean_rate_limit() {
    // Release review P0 (5 Dec): finney answered a write inside the 100-block limit with an
    // outage, not TooFast; the signer then owed burn again and the audited row never landed.
    let Some(db) = TestDb::new("mode_b_finney_rate_limit").await else { return };
    let fake = chain(ConsensusMode::Null, false);
    // Finney's ratio: a 100-block limit in a 360-block epoch (the test config's tempo is 40).
    fake.set_rate_limit(12);
    fake.set_unclean_rate_limit(true);
    let mut p = primary(&db, &fake, Faults::default());
    p.tick().await.unwrap();
    db.settle(1, &[(1, 1_000)]).await;
    fake.advance(fake.blocks_to_epoch());
    let mut landed = false;
    while fake.blocks_to_epoch() > 2 {
        let _ = p.tick().await;
        if pays_the_miner(&fake).await {
            landed = true;
            break;
        }
        fake.advance(2);
    }
    assert!(landed, "the audited row lands within the epoch after its close");
    db.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn mode_b_a_row_that_landed_but_answered_unavailable_counts_as_sent() {
    // A lost finalization watch: the row is on chain. Assuming the worst would owe burn and put it
    // back, so the miners would not be paid for the epoch.
    let Some(db) = TestDb::new("mode_b_lost_outcome").await else { return };
    let fake = chain(ConsensusMode::Null, false);
    let mut p = primary(&db, &fake, Faults::default());
    p.tick().await.unwrap();
    db.settle(1, &[(1, 1_000)]).await;
    fake.advance(fake.blocks_to_epoch());
    let _ = p.tick().await; // the boundary: burn back, close, audit; the row waits for the limit
    assert!(!pays_the_miner(&fake).await);
    fake.lose_write_outcomes(1);
    fake.advance(6);
    let _ = p.tick().await;
    assert!(pays_the_miner(&fake).await, "the row landed");
    fake.advance(6);
    p.tick().await.unwrap();
    assert!(pays_the_miner(&fake).await, "and was not replaced by burn");
    fake.advance(fake.blocks_to_epoch());
    p.tick().await.unwrap();
    let line = p.last_settlement().unwrap().lines.first().unwrap().clone();
    assert!(line.credited.get() > 0, "the miner was paid: {line:?}");
    db.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn mode_b_a_restart_between_the_close_and_the_send_still_sends_the_row_in_its_epoch() {
    // Mainnet 5 Dec 15:37: the signer was restarted one second after a close, before its row was
    // sent; the new process took the stored summary as sent and the epoch went unpaid.
    let Some(db) = TestDb::new("mode_b_restart_before_send").await else { return };
    let fake = chain(ConsensusMode::Null, false);
    fake.set_rate_limit(1_000); // the predecessor closes but cannot send
    let mut first = primary(&db, &fake, Faults::default());
    first.tick().await.unwrap();
    db.settle(1, &[(1, 1_000)]).await;
    fake.advance(fake.blocks_to_epoch());
    let _ = first.tick().await; // closed, audited and planned; the burn and the row wait
    let key = sn46_epoch::key_of(&first_summary_epoch(&db).await).unwrap();
    assert!(!pays_the_miner(&fake).await);
    drop(first);
    fake.set_rate_limit(12);
    let mut second = primary(&db, &fake, Faults::default());
    let mut landed = false;
    while fake.blocks_to_epoch() > 2 {
        let _ = second.tick().await;
        if pays_the_miner(&fake).await {
            landed = true;
            break;
        }
        fake.advance(1);
    }
    assert!(landed, "the row closed before the restart was sent in its epoch");
    fake.advance(fake.blocks_to_epoch());
    second.tick().await.unwrap();
    assert!(db.store.settled(key).await.unwrap());
    let line = *second.last_settlement().unwrap().lines.first().unwrap();
    assert!(line.credited.get() > 0, "the miner was paid: {line:?}");
    db.finish().await;
}

/// The in-process auditor, noting whether the burn row stood on chain when it was called.
struct BurnFirst {
    inner: InProcess,
    burn_stood: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Auditor for BurnFirst {
    async fn audit(&self, key: i64, force_fail: bool) -> Result<(), SignerError> {
        let stored = self.inner.chain.weights(NETUID, Uid::new(1)).await.unwrap();
        let burn = stored == vec![(Uid::new(0), 65_535)];
        self.burn_stood.store(burn, std::sync::atomic::Ordering::SeqCst);
        self.inner.audit(key, force_fail).await
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn mode_b_a_restart_before_the_audit_writes_the_burn_before_auditing_then_sends_the_row() {
    // Codex (restart-replan): the recovery audit takes minutes; the last epoch's real row must
    // not stand meanwhile.
    let Some(db) = TestDb::new("mode_b_restart_before_audit").await else { return };
    let fake = chain(ConsensusMode::Null, false);
    let ours = fake.client(Hotkey::from_public_key(VALIDATOR));
    let real = sn46_types::epoch::WeightRow::for_mode(
        ConsensusMode::Null,
        vec![(Uid::new(5), 65_535)],
        (Uid::new(0), 1),
    )
    .unwrap();
    ours.set_weights(NETUID, &real).await.unwrap();
    fake.set_rate_limit(1_000); // neither the burn nor a row goes before the restart
    let signer = primary(&db, &fake, Faults::default()).signer;
    let (log, _w) = Logger::start(std::io::sink(), Level::Info, 1_000).unwrap();
    let mut first = Primary::new(signer, Broken, Faults::default(), common::quote(), log);
    let _ = first.tick().await;
    db.settle(1, &[(1, 1_000)]).await;
    fake.advance(fake.blocks_to_epoch());
    let _ = first.tick().await; // closed and stored; the audit cannot run
    drop(first);
    fake.set_rate_limit(12);
    let burn_stood = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let base = primary(&db, &fake, Faults::default());
    let inner = InProcess { store: db.audit_store.clone(), chain: ours.clone(), config: config() };
    let auditor = BurnFirst { inner, burn_stood: burn_stood.clone() };
    let (log, _w) = Logger::start(std::io::sink(), Level::Info, 1_000).unwrap();
    let mut second = Primary::new(base.signer, auditor, Faults::default(), common::quote(), log);
    let mut landed = false;
    while fake.blocks_to_epoch() > 2 {
        let _ = second.tick().await;
        if pays_the_miner(&fake).await
            && !ours
                .weights(NETUID, Uid::new(1))
                .await
                .unwrap()
                .iter()
                .any(|(u, w)| *u == Uid::new(5) && *w == 65_535)
        {
            landed = true;
            break;
        }
        fake.advance(1);
    }
    assert!(burn_stood.load(std::sync::atomic::Ordering::SeqCst), "burn written before the audit");
    assert!(landed, "the audited row was sent in its epoch");
    db.finish().await;
}

/// Whether the row at the head pays the miner, read at the head block (not through `weights`,
/// whose stale-read knob is for the signer's own reads).
async fn pays_at_head(fake: &FakeChain) -> bool {
    let ours = fake.client(Hotkey::from_public_key(VALIDATOR));
    let head = ours.head().await.unwrap().block;
    let stored = ours.weights_at(NETUID, Uid::new(1), head).await.unwrap();
    stored.iter().any(|(uid, w)| *uid == Uid::new(5) && *w > 0)
}

#[tokio::test(flavor = "multi_thread")]
async fn mode_b_a_read_back_from_a_node_one_write_behind_is_not_a_mismatch() {
    // Mainnet 5 Dec 17:32: the audited row landed and was stored as sent, but the read-back hit
    // a node behind the entrypoint's load balancer, read the burn row, and the signer owed the
    // burn back just before the boundary that would have paid the row.
    let Some(db) = TestDb::new("mode_b_stale_read_back").await else { return };
    let fake = chain(ConsensusMode::Null, false);
    let mut p = primary(&db, &fake, Faults::default());
    p.tick().await.unwrap();
    db.settle(1, &[(1, 1_000)]).await;
    fake.advance(fake.blocks_to_epoch());
    p.tick().await.unwrap(); // the boundary: burn, close, audit, plan
    let mut landed = false;
    while fake.blocks_to_epoch() > 2 {
        fake.stale_weight_reads(1); // a head read of the row answers one write behind
        let _ = p.tick().await;
        if pays_at_head(&fake).await {
            landed = true;
            break;
        }
        fake.advance(1);
    }
    assert!(landed, "the row was sent");
    fake.stale_weight_reads(0);
    while fake.blocks_to_epoch() > 1 {
        let _ = p.tick().await;
        fake.advance(1);
    }
    assert!(pays_at_head(&fake).await, "the row still stands at the boundary");
    db.finish().await;
}
