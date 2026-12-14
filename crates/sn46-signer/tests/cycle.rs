//! The primary through whole epochs on the fake chain and a ledger (PRD P6 mode B tests): work of
//! N paid by the row set during N+1 with the miner weighted, the burn row put back after the
//! payout, settled against what the chain credited; a forced audit failure sends burn and the
//! miner's claim is carried; a corrupted read-back restores burn.
//!
//! Every case runs on the ledger in memory, with no database, and again through control's
//! endpoint in process (`endpoint::*`: the signer and the auditor on `HttpSource`, each with its
//! own bound key), the path the binaries take. Three run again on Postgres (`postgres::*`), as
//! contract tests of the source control serves the endpoint from; no binary holds it.

mod world;

use sn46_chain::ChainClient;
use sn46_epoch::source::EpochSource;
use sn46_signer::SignerError;
use sn46_signer::cycle::Faults;
use sn46_signer::cycle::audit::Auditor;
use sn46_signer::cycle::report::Outcome;
use sn46_types::epoch::ConsensusMode;
use sn46_types::ids::{Hotkey, Uid};
use world::common::{self, MINER, NETUID, VALIDATOR, config};
use world::{InProcess, Ledger, World, burn_row};

/// Each case as a test on the ledger in memory.
macro_rules! in_memory {
    ($($case:ident),* $(,)?) => {
        $(
            #[tokio::test(flavor = "multi_thread")]
            async fn $case() {
                cases::$case(&World::mem()).await;
            }
        )*
        mod endpoint {
            $(
                #[tokio::test(flavor = "multi_thread")]
                async fn $case() {
                    super::cases::$case(&super::World::http().await).await;
                }
            )*
        }
    };
}

in_memory!(
    mode_b_pays_the_miner_for_its_work_then_burns_by_default_and_carries_on_failure,
    a_corrupted_read_back_puts_the_burn_row_back,
    a_close_whose_audit_cannot_run_falls_back_to_the_burn_row,
    a_restarted_primary_settles_the_epoch_its_predecessor_left_unsettled,
    mode_b_a_restart_between_the_row_and_its_payout_keeps_the_row_and_pays_the_miner,
    mode_b_a_restart_after_the_boundary_burns_the_row_left_from_the_epoch_before,
    a_close_whose_audit_process_failed_is_still_settled_and_later_closes_go_on,
    a_fallback_burn_row_naming_a_miner_is_never_written,
    a_close_whose_sends_kept_failing_past_its_boundary_is_still_settled,
    a_restart_whose_recovery_fails_still_puts_the_burn_row_back,
    a_staked_miner_is_credited_its_row_share_not_its_stake_dividend,
    a_row_other_than_the_summarys_pays_nothing_toward_its_claims,
    the_owner_hotkey_validator_burns_on_its_own_uid_and_pays_the_miner,
    mode_b_on_finney_the_row_lands_after_the_boundary_burn_despite_an_unclean_rate_limit,
    mode_b_a_row_that_landed_but_answered_unavailable_counts_as_sent,
    mode_b_a_restart_between_the_close_and_the_send_still_sends_the_row_in_its_epoch,
    mode_b_a_restart_before_the_audit_writes_the_burn_before_auditing_then_sends_the_row,
    mode_b_a_read_back_from_a_node_one_write_behind_is_not_a_mismatch,
);

/// How the chain is run for [`every_state_after_a_restart_recovers`].
#[derive(Debug, Clone, Copy)]
struct Restart {
    mode_a: bool,
    /// The predecessor dies after this many ticks.
    after: usize,
    /// The successor's first write (the burn it owes) lands but answers as if the node were gone.
    uncertain_write: bool,
}

/// Three ticks an epoch: at the boundary, and twice past the weights rate limit.
const TICKS_PER_EPOCH: usize = 3;
/// The epochs with a predecessor that may die in them: work is settled in the first two.
const EPOCHS_WATCHED: usize = 4;

const fn mode_of(case: Restart) -> ConsensusMode {
    if case.mode_a { ConsensusMode::Yuma } else { ConsensusMode::Null }
}

/// What the miner is owed for each of its two answers: enough to weigh in a row at any tempo.
const WORK: u64 = 1_000_000;

/// One step of the run: the chain moves, the boundary job runs, the primary ticks.
async fn step(w: &World<world::Mem>, p: &mut world::TestPrimary<world::Mem>, n: usize) -> bool {
    if n % TICKS_PER_EPOCH == 0 {
        if n / TICKS_PER_EPOCH < 2 {
            w.ledger.settle(&[(n as u128 + 1, WORK)]).await;
        }
        w.fake.advance(w.fake.blocks_to_epoch());
    } else {
        w.fake.advance(6);
    }
    w.tick(p).await.is_ok()
}

/// A predecessor killed after `after` ticks and a successor that knows only what the ledger and
/// the chain hold: whatever was pending (a close, an audit, a send, a commit waiting for its
/// reveal, a settlement), every stored summary is settled, the work is paid or carried in full,
/// and the cycle comes to rest.
async fn restart_recovers(case: Restart) {
    let ctx = format!("{case:?}");
    let w = World::mem_on(common::chain(mode_of(case), case.mode_a));
    if case.mode_a {
        // An epoch long enough for drand's margins (tempo 360 at 0.31 s, as on the local chain).
        w.fake.set_tempo(360);
    }
    let mut first = w.primary(Faults::default());
    let mut n = 0;
    while n < case.after {
        step(&w, &mut first, n).await;
        n += 1;
    }
    drop(first);
    if case.uncertain_write {
        w.fake.lose_write_outcomes(1);
    }
    let mut second = w.primary(Faults::default());
    let total = (EPOCHS_WATCHED + 4) * TICKS_PER_EPOCH;
    let mut at_rest = false;
    while n < total {
        // Mode A waits within an epoch (a reveal, the settlement before a close): the epoch's
        // last tick is the one that must have nothing left to complain of.
        at_rest = step(&w, &mut second, n).await;
        n += 1;
    }
    assert!(at_rest, "{ctx}: the cycle still fails four epochs after the last restart");
    let state = second.state();
    assert!(state.pending_close().is_none(), "{ctx}: a close is still owed");
    assert!(state.burn_owed(case.mode_a).is_none(), "{ctx}: a burn is still owed");
    // Every summary but the latest is settled, and its lines account for its claims in full.
    let source = w.ledger.source();
    let latest = source.latest_summary().await.unwrap().expect("epochs were closed");
    let (mut at, mut paid, mut credited, mut settled) = (latest.previous, 0u64, 0u64, 0u32);
    while let Some(previous) = at {
        let stored = source.summary_at(previous.key).await.unwrap().unwrap();
        let summary = sn46_types::epoch::EpochSummary::parse(&stored.bytes).unwrap();
        let rows = source.payout_rows(previous.key).await.unwrap();
        assert_eq!(rows.len(), summary.miners.len(), "{ctx}: epoch {} unsettled", previous.key);
        for (_, row) in &rows {
            let unpaid = row.claim.units().get().saturating_sub(row.credited.get());
            let kept = row.carried.units().get() + row.dust_written_off.units().get();
            assert_eq!(kept, unpaid, "{ctx}: epoch {}: {row:?}", previous.key);
            credited += row.credited.get();
            // Paid or written off here, and for the latest settled epoch what it carries on.
            paid += row.claim.units().get() - unpaid + row.dust_written_off.units().get();
            if settled == 0 {
                paid += row.carried.units().get();
            }
        }
        settled += 1;
        at = stored.previous;
    }
    assert!(settled as usize >= EPOCHS_WATCHED, "{ctx}: only {settled} epochs settled");
    assert_eq!(paid, 2 * WORK, "{ctx}: the miner's units, paid, written off or carried");
    assert!(credited > 0, "{ctx}: a real row went out and paid after the restart");
}

#[tokio::test(flavor = "multi_thread")]
async fn every_state_after_a_restart_recovers() {
    for mode_a in [false, true] {
        for after in 0..=EPOCHS_WATCHED * TICKS_PER_EPOCH {
            for uncertain_write in [false, true] {
                restart_recovers(Restart { mode_a, after, uncertain_write }).await;
            }
        }
    }
}

/// Three of the cases again on Postgres, through the source control's endpoint serves: a whole
/// cycle with a failed audit, a restart that settles from what is stored, and a restart that
/// reads a stored verdict. Without `SN46_LEDGER_TEST_URL` they print SKIPPED and pass.
mod postgres {
    use super::*;

    macro_rules! on_postgres {
        ($($case:ident),* $(,)?) => {$(
            #[tokio::test(flavor = "multi_thread")]
            async fn $case() {
                let Some(w) = World::pg(stringify!($case)).await else { return };
                cases::$case(&w).await;
                w.finish().await;
            }
        )*};
    }

    on_postgres!(
        mode_b_pays_the_miner_for_its_work_then_burns_by_default_and_carries_on_failure,
        a_restarted_primary_settles_the_epoch_its_predecessor_left_unsettled,
        mode_b_a_restart_between_the_close_and_the_send_still_sends_the_row_in_its_epoch,
    );
}

/// The cases, on any ledger.
mod cases {
    use super::*;

    pub async fn mode_b_pays_the_miner_for_its_work_then_burns_by_default_and_carries_on_failure<
        L: Ledger,
    >(
        w: &World<L>,
    ) {
        let fake = &w.fake;
        let mut p = w.primary(Faults::default());
        w.tick(&mut p).await.unwrap(); // starts mid-epoch
        w.ledger.settle(&[(1, 1_000), (2, 1_200)]).await;
        w.next_epoch(&mut p).await; // closes the epoch with the work, sets the row
        let ours = w.ours();
        let stored = ours.weights(NETUID, Uid::new(1)).await.unwrap();
        assert!(stored.iter().any(|(uid, w)| *uid == Uid::new(5) && *w > 0), "{stored:?}");
        // The next boundary pays the row: settled against the credits, then burn goes back.
        fake.advance(fake.blocks_to_epoch());
        w.tick(&mut p).await.unwrap();
        let settled = p.last_settlement().unwrap();
        let line = settled.lines.first().unwrap();
        assert_eq!(line.carried.claim.units().get(), 2_200);
        // Paid to within one weight step of the pool (40 alpha at 1,000,000 units: about 610
        // units), the rest carried as dust (P2).
        let step = 40_000_000 / 65_535;
        let (applied, after) =
            (line.carried.applied.units().get(), line.carried.balance_after.units().get());
        assert_eq!(applied + after, 2_200, "{line:?}");
        assert!(after < step && line.credited.get() > 2_200 - step, "{line:?}");
        assert_eq!(ours.weights(NETUID, Uid::new(1)).await.unwrap(), burn_row());
        // A forced audit failure: the burn row is sent and the claim carried.
        p.faults.force_fail_audit = true;
        w.ledger.settle(&[(3, 1_000)]).await;
        fake.advance(6);
        w.tick(&mut p).await.unwrap();
        fake.advance(fake.blocks_to_epoch());
        // The close is stored and the audit is the one operation that failed, by name.
        let report = w.report(&mut p).await;
        assert_eq!(report.close.outcome, Outcome::Done);
        assert_eq!(
            report.audit.outcome,
            Outcome::failed(SignerError::AuditRefused("forced".into()))
        );
        assert_eq!(report.failures().count(), 1, "{report:?}");
        fake.advance(6);
        w.tick(&mut p).await.unwrap();
        fake.advance(fake.blocks_to_epoch());
        assert!(matches!(w.tick(&mut p).await, Err(SignerError::AuditRefused(_))));
        let carried = p.last_settlement().unwrap().lines.first().unwrap().carried;
        assert_eq!(carried.applied.units().get(), 0, "nothing paid while the audit fails");
        assert!(carried.balance_after.units().get() >= 1_000, "the claim is carried: {carried:?}");
    }

    pub async fn a_corrupted_read_back_puts_the_burn_row_back<L: Ledger>(w: &World<L>) {
        let mut p = w.primary(Faults { corrupt_readback: true, ..Faults::default() });
        w.tick(&mut p).await.unwrap();
        w.ledger.settle(&[(1, 1_000)]).await;
        w.fake.advance(w.fake.blocks_to_epoch());
        w.tick(&mut p).await.unwrap();
        w.fake.advance(6);
        // The row landed and read back as another: the send failed, whatever was closed and
        // audited before it (the updater judges a release by this), and the row is kept for
        // its settlement.
        let sent = w.report(&mut p).await;
        let why = sent.send.outcome.failure().map(sn46_signer::cycle::report::Failure::why);
        assert_eq!(why, Some(sn46_signer::cycle::report::Why::ReadBack), "{sent:?}");
        assert!(p.state().sent().is_some() && p.state().planned().is_none());
        // The burn row waits for the rate limit that write took: nothing is restored yet, and
        // the log does not say it is.
        use sn46_log::events::EpochEvent;
        let so_far = w.logged(&EpochEvent::ChainChecks { mode: "mark" }, "chain checks mode");
        assert!(so_far.contains("row read back differs"), "{so_far}");
        assert!(!so_far.contains("burn row restored"), "{so_far}");
        w.fake.advance(6);
        w.tick(&mut p).await.unwrap();
        let after = w.logged(&EpochEvent::ChainSettingChanged { what: "mark" }, "setting changed");
        assert_eq!(after.matches("burn row restored").count(), 1, "{after}");
        let ours = w.ours();
        assert_eq!(ours.weights(NETUID, Uid::new(1)).await.unwrap(), burn_row());
    }

    /// An auditor that never runs: the close is stored, the audit is not.
    struct Broken;

    impl Auditor for Broken {
        async fn audit(&self, _key: i64, _force_fail: bool) -> Result<(), SignerError> {
            Err(SignerError::Auditor("exited with 1".into()))
        }
    }

    pub async fn a_close_whose_audit_cannot_run_falls_back_to_the_burn_row<L: Ledger>(
        w: &World<L>,
    ) {
        let fake = &w.fake;
        let ours = w.ours();
        // A real row was paying before: the fallback must replace it, not leave it.
        let real = sn46_types::epoch::WeightRow::for_mode(
            ConsensusMode::Null,
            vec![(Uid::new(5), 65_535)],
            (Uid::new(0), 1),
        )
        .unwrap();
        ours.set_weights(NETUID, &real).await.unwrap();
        let mut broken = w.primary_audited_by(Broken, Faults::default(), config());
        w.ledger.settle(&[(1, 1_000)]).await;
        fake.advance(6);
        let _ = w.tick(&mut broken).await;
        fake.advance(fake.blocks_to_epoch());
        assert!(w.tick(&mut broken).await.is_err(), "the audit failure is reported");
        fake.advance(6);
        let _ = w.tick(&mut broken).await;
        assert_eq!(ours.weights(NETUID, Uid::new(1)).await.unwrap(), burn_row());
    }

    pub async fn a_restarted_primary_settles_the_epoch_its_predecessor_left_unsettled<L: Ledger>(
        w: &World<L>,
    ) {
        let fake = &w.fake;
        let mut first = w.primary(Faults::default());
        w.tick(&mut first).await.unwrap();
        w.ledger.settle(&[(1, 1_000)]).await;
        w.next_epoch(&mut first).await; // closed and sent, then the process dies
        let key = w.latest_key().await;
        drop(first);
        let mut second = w.primary(Faults::default());
        w.tick(&mut second).await.unwrap(); // recovers the unsettled summary
        fake.advance(fake.blocks_to_epoch());
        w.tick(&mut second).await.unwrap();
        assert!(w.settled(key).await, "the recovered epoch was settled");
    }

    pub async fn mode_b_a_restart_between_the_row_and_its_payout_keeps_the_row_and_pays_the_miner<
        L: Ledger,
    >(
        w: &World<L>,
    ) {
        let fake = &w.fake;
        let ours = w.ours();
        let mut first = w.primary(Faults::default());
        w.tick(&mut first).await.unwrap();
        w.ledger.settle(&[(1, 1_000), (2, 1_200)]).await;
        w.next_epoch(&mut first).await; // closed, audited, the real row set and read back
        let row = ours.weights(NETUID, Uid::new(1)).await.unwrap();
        assert!(row.iter().any(|(uid, w)| *uid == Uid::new(5) && *w > 0), "{row:?}");
        let key = w.latest_key().await;
        drop(first); // killed before the boundary that pays the row
        let mut second = w.primary(Faults::default());
        w.tick(&mut second).await.unwrap();
        fake.advance(6); // past the weights rate limit: a burn owed would be written now
        w.tick(&mut second).await.unwrap();
        assert_eq!(ours.weights(NETUID, Uid::new(1)).await.unwrap(), row, "the real row stays");
        fake.advance(fake.blocks_to_epoch());
        w.tick(&mut second).await.unwrap();
        assert!(w.settled(key).await);
        let line = *second.last_settlement().unwrap().lines.first().unwrap();
        assert_eq!(line.carried.claim.units().get(), 2_200);
        let step = 40_000_000 / 65_535;
        assert!(line.credited.get() > 2_200 - step, "the miner was paid for the epoch: {line:?}");
        // After the payout the burn row goes back, as without a restart.
        fake.advance(6);
        w.tick(&mut second).await.unwrap();
        assert_eq!(ours.weights(NETUID, Uid::new(1)).await.unwrap(), burn_row());
    }

    pub async fn mode_b_a_restart_after_the_boundary_burns_the_row_left_from_the_epoch_before<
        L: Ledger,
    >(
        w: &World<L>,
    ) {
        let fake = &w.fake;
        let ours = w.ours();
        let mut first = w.primary(Faults::default());
        w.tick(&mut first).await.unwrap();
        w.ledger.settle(&[(1, 1_000)]).await;
        w.next_epoch(&mut first).await;
        drop(first);
        // The boundary that pays the row passes while no signer runs: the row must not pay again.
        fake.advance(fake.blocks_to_epoch());
        let mut second = w.primary(Faults::default());
        w.tick(&mut second).await.unwrap();
        fake.advance(6);
        w.tick(&mut second).await.unwrap();
        assert_eq!(ours.weights(NETUID, Uid::new(1)).await.unwrap(), burn_row());
    }

    /// The auditor in process, whose process fails while `down` is set.
    struct Flaky<S> {
        down: std::sync::atomic::AtomicBool,
        inner: InProcess<S>,
    }

    impl<S: EpochSource + Send + Sync> Auditor for Flaky<S> {
        async fn audit(&self, key: i64, force_fail: bool) -> Result<(), SignerError> {
            if self.down.load(std::sync::atomic::Ordering::Acquire) {
                return Err(SignerError::Auditor("exited with 1".into()));
            }
            self.inner.audit(key, force_fail).await
        }
    }

    pub async fn a_close_whose_audit_process_failed_is_still_settled_and_later_closes_go_on<
        L: Ledger,
    >(
        w: &World<L>,
    ) {
        let fake = &w.fake;
        let flaky = Flaky { down: std::sync::atomic::AtomicBool::new(true), inner: w.auditor() };
        let mut p = w.primary_audited_by(flaky, Faults::default(), config());
        w.tick(&mut p).await.unwrap();
        w.ledger.settle(&[(1, 1_000)]).await;
        fake.advance(fake.blocks_to_epoch());
        assert!(w.tick(&mut p).await.is_err(), "the audit process failed");
        let first = w.latest_key().await;
        p.auditor.down.store(false, std::sync::atomic::Ordering::Release);
        for _ in 0..3 {
            for step in [6, fake.blocks_to_epoch(), 6, 6] {
                fake.advance(step);
                let _ = w.tick(&mut p).await;
            }
        }
        assert!(w.settled(first).await, "the failed-audit close was settled");
    }

    pub async fn a_fallback_burn_row_naming_a_miner_is_never_written<L: Ledger>(w: &World<L>) {
        let fake = &w.fake;
        let mut p = w.primary(Faults::default());
        // A misconfigured burn UID: a registered miner, not the owner's.
        p.signer.config.burn_uid = Uid::new(5);
        assert!(w.tick(&mut p).await.is_err(), "the start-up burn is refused");
        fake.advance(6);
        let _ = w.tick(&mut p).await;
        let ours = w.ours();
        let stored = ours.weights(NETUID, Uid::new(1)).await.unwrap();
        assert!(!stored.iter().any(|(uid, w)| *uid == Uid::new(5) && *w > 0), "{stored:?}");
    }

    pub async fn a_close_whose_sends_kept_failing_past_its_boundary_is_still_settled<L: Ledger>(
        w: &World<L>,
    ) {
        let fake = &w.fake;
        let mut p = w.primary(Faults::default());
        w.tick(&mut p).await.unwrap();
        w.ledger.settle(&[(1, 1_000)]).await;
        // Every write refused for longer than an epoch.
        fake.set_rate_limit(10_000);
        fake.advance(fake.blocks_to_epoch());
        let _ = w.tick(&mut p).await;
        let first = w.latest_key().await;
        fake.advance(fake.blocks_to_epoch());
        let _ = w.tick(&mut p).await;
        fake.set_rate_limit(1);
        for _ in 0..3 {
            fake.advance(6);
            let _ = w.tick(&mut p).await;
            fake.advance(fake.blocks_to_epoch());
            let _ = w.tick(&mut p).await;
        }
        assert!(w.settled(first).await, "the unsent close was settled");
    }

    pub async fn a_restart_whose_recovery_fails_still_puts_the_burn_row_back<L: Ledger>(
        w: &World<L>,
    ) {
        let fake = &w.fake;
        let ours = w.ours();
        let real = sn46_types::epoch::WeightRow::for_mode(
            ConsensusMode::Null,
            vec![(Uid::new(5), 65_535)],
            (Uid::new(0), 1),
        )
        .unwrap();
        ours.set_weights(NETUID, &real).await.unwrap();
        let mut p = w.primary(Faults::default());
        // The ledger goes away before the restart's recovery can read it.
        w.ledger_down(true);
        fake.advance(6);
        assert!(w.tick(&mut p).await.is_err(), "recovery failed");
        assert_eq!(ours.weights(NETUID, Uid::new(1)).await.unwrap(), burn_row());
    }

    /// The epoch block that paid the last settled row and the miner's alpha change across it.
    async fn paid<L: Ledger>(w: &World<L>) -> (sn46_types::ids::Block, u64, u64) {
        let ours = w.ours();
        let at = ours.subnet(NETUID).await.unwrap().last_epoch_block;
        let before = sn46_types::ids::Block::new(at.get() - 1);
        let miner = Hotkey::from_public_key(MINER);
        let delta = ours.hotkey_alpha_at(NETUID, &miner, at).await.unwrap()
            - ours.hotkey_alpha_at(NETUID, &miner, before).await.unwrap();
        let incentive = ours.miner_emission_at(NETUID, at).await.unwrap().unwrap()[5];
        (at, delta, incentive)
    }

    pub async fn a_staked_miner_is_credited_its_row_share_not_its_stake_dividend<L: Ledger>(
        w: &World<L>,
    ) {
        // Issue 14: under Null every staked UID earns stake dividends; a miner that keeps its alpha
        // staked sees its `TotalHotkeyAlpha` rise by more than the row paid it. Only the row
        // counts.
        let fake = &w.fake;
        fake.set_stake(Uid::new(5), 3_000_000);
        fake.set_dividend_per_epoch(5_000_000_000);
        let mut p = w.primary(Faults::default());
        w.tick(&mut p).await.unwrap();
        w.ledger.settle(&[(1, 1_000), (2, 1_200)]).await;
        w.next_epoch(&mut p).await;
        fake.advance(fake.blocks_to_epoch());
        w.tick(&mut p).await.unwrap();
        let line = *p.last_settlement().unwrap().lines.first().unwrap();
        let (_, delta, incentive) = paid(w).await;
        assert!(delta > incentive + 1_000_000_000, "the alpha change holds the dividend: {delta}");
        let units = |rao: u64| sn46_payout::chain::value(rao, common::UNITS_PER_ALPHA);
        assert_eq!(line.credited, units(incentive), "credited is the row's share");
        assert!(units(delta).get() > 2_200 * 2, "the old reading would have credited the dividend");
        let step = 40_000_000 / 65_535;
        assert!(line.carried.balance_after.units().get() < step, "{line:?}");
    }

    pub async fn a_row_other_than_the_summarys_pays_nothing_toward_its_claims<L: Ledger>(
        w: &World<L>,
    ) {
        let fake = &w.fake;
        let mut p = w.primary(Faults::default());
        w.tick(&mut p).await.unwrap();
        w.ledger.settle(&[(1, 1_000)]).await;
        w.next_epoch(&mut p).await;
        // Our hotkey stores another row before the boundary (a second writer of our key): it pays
        // the miner, but it is not the audited summary's row.
        let ours = w.ours();
        let other = sn46_types::epoch::WeightRow::for_mode(
            ConsensusMode::Null,
            vec![(Uid::new(5), 65_535)],
            (Uid::new(0), 1),
        )
        .unwrap();
        ours.set_weights(NETUID, &other).await.unwrap();
        fake.advance(fake.blocks_to_epoch());
        w.tick(&mut p).await.unwrap();
        let (_, delta, incentive) = paid(w).await;
        assert!(incentive > 0 && delta == incentive, "the other row paid the miner");
        let line = *p.last_settlement().unwrap().lines.first().unwrap();
        assert_eq!(line.credited.get(), 0, "not our row: nothing credited, the claim carries");
        assert_eq!(line.carried.balance_after.units().get(), 1_000);
    }

    pub async fn the_owner_hotkey_validator_burns_on_its_own_uid_and_pays_the_miner<L: Ledger>(
        w: &World<L>,
    ) {
        // SN46 (2 Dec): our validator hotkey is the subnet owner hotkey, the burn UID its own. The
        // real row and the burn row both go out; the chain keeps the self-weight and burns it, and
        // the burn share is credited to nobody.
        let fake = &w.fake;
        let ours = Hotkey::from_public_key(VALIDATOR);
        fake.set_owner_hotkey(Some(ours));
        let config = sn46_epoch::close::EpochConfig { burn_uid: Uid::new(1), ..config() };
        let mut p = w.primary_with(Faults::default(), config);
        w.tick(&mut p).await.unwrap();
        let client = fake.client(ours);
        assert_eq!(client.weights(NETUID, Uid::new(1)).await.unwrap(), vec![(Uid::new(1), 65_535)]);
        w.ledger.settle(&[(1, 1_000), (2, 1_200)]).await;
        w.next_epoch(&mut p).await;
        let row = client.weights(NETUID, Uid::new(1)).await.unwrap();
        assert!(
            row.iter().any(|(u, w)| *u == Uid::new(5) && *w > 0),
            "the real row landed: {row:?}"
        );
        assert!(row.iter().any(|(u, w)| *u == Uid::new(1) && *w > 0), "its burn on us: {row:?}");
        fake.advance(fake.blocks_to_epoch());
        w.tick(&mut p).await.unwrap();
        let line = *p.last_settlement().unwrap().lines.first().unwrap();
        let (at, _, incentive) = paid(w).await;
        let emitted = client.miner_emission_at(NETUID, at).await.unwrap().unwrap();
        assert!(emitted[1] > 0, "the chain kept the owner's self-weight");
        assert_eq!(client.hotkey_alpha_at(NETUID, &ours, at).await.unwrap(), 0, "and burned it");
        let units = |rao: u64| sn46_payout::chain::value(rao, common::UNITS_PER_ALPHA);
        assert_eq!(line.credited, units(incentive));
        assert_eq!(line.carried.claim.units().get(), 2_200);
        fake.advance(6);
        w.tick(&mut p).await.unwrap();
        assert_eq!(client.weights(NETUID, Uid::new(1)).await.unwrap(), vec![(Uid::new(1), 65_535)]);
    }

    pub async fn mode_b_on_finney_the_row_lands_after_the_boundary_burn_despite_an_unclean_rate_limit<
        L: Ledger,
    >(
        w: &World<L>,
    ) {
        // Release review P0 (5 Dec): finney answered a write inside the 100-block limit with an
        // outage, not TooFast; the signer then owed burn again and the audited row never landed.
        let fake = &w.fake;
        // Finney's ratio: a 100-block limit in a 360-block epoch (the test config's tempo is 40).
        fake.set_rate_limit(12);
        fake.set_unclean_rate_limit(true);
        let mut p = w.primary(Faults::default());
        w.tick(&mut p).await.unwrap();
        w.ledger.settle(&[(1, 1_000)]).await;
        fake.advance(fake.blocks_to_epoch());
        let mut landed = false;
        while fake.blocks_to_epoch() > 2 {
            let _ = w.tick(&mut p).await;
            if w.pays_the_miner().await {
                landed = true;
                break;
            }
            fake.advance(2);
        }
        assert!(landed, "the audited row lands within the epoch after its close");
    }

    pub async fn mode_b_a_row_that_landed_but_answered_unavailable_counts_as_sent<L: Ledger>(
        w: &World<L>,
    ) {
        // A lost finalization watch: the row is on chain. Assuming the worst would owe burn and put
        // it back, so the miners would not be paid for the epoch.
        let fake = &w.fake;
        let mut p = w.primary(Faults::default());
        w.tick(&mut p).await.unwrap();
        w.ledger.settle(&[(1, 1_000)]).await;
        fake.advance(fake.blocks_to_epoch());
        let _ = w.tick(&mut p).await; // the boundary: burn back, close, audit; the row waits for the limit
        assert!(!w.pays_the_miner().await);
        fake.lose_write_outcomes(1);
        fake.advance(6);
        let _ = w.tick(&mut p).await;
        assert!(w.pays_the_miner().await, "the row landed");
        fake.advance(6);
        w.tick(&mut p).await.unwrap();
        assert!(w.pays_the_miner().await, "and was not replaced by burn");
        fake.advance(fake.blocks_to_epoch());
        w.tick(&mut p).await.unwrap();
        let line = p.last_settlement().unwrap().lines.first().unwrap().clone();
        assert!(line.credited.get() > 0, "the miner was paid: {line:?}");
    }

    pub async fn mode_b_a_restart_between_the_close_and_the_send_still_sends_the_row_in_its_epoch<
        L: Ledger,
    >(
        w: &World<L>,
    ) {
        // Mainnet 5 Dec 15:37: the signer was restarted one second after a close, before its row
        // was sent; the new process took the stored summary as sent and the epoch went
        // unpaid.
        let fake = &w.fake;
        fake.set_rate_limit(1_000); // the predecessor closes but cannot send
        let mut first = w.primary(Faults::default());
        w.tick(&mut first).await.unwrap();
        w.ledger.settle(&[(1, 1_000)]).await;
        fake.advance(fake.blocks_to_epoch());
        let _ = w.tick(&mut first).await; // closed, audited and planned; the burn and the row wait
        let key = w.latest_key().await;
        assert!(!w.pays_the_miner().await);
        drop(first);
        fake.set_rate_limit(12);
        let mut second = w.primary(Faults::default());
        let mut landed = false;
        while fake.blocks_to_epoch() > 2 {
            let _ = w.tick(&mut second).await;
            if w.pays_the_miner().await {
                landed = true;
                break;
            }
            fake.advance(1);
        }
        assert!(landed, "the row closed before the restart was sent in its epoch");
        fake.advance(fake.blocks_to_epoch());
        w.tick(&mut second).await.unwrap();
        assert!(w.settled(key).await);
        let line = *second.last_settlement().unwrap().lines.first().unwrap();
        assert!(line.credited.get() > 0, "the miner was paid: {line:?}");
    }

    /// The in-process auditor, noting whether the burn row stood on chain when it was called.
    struct BurnFirst<S> {
        inner: InProcess<S>,
        burn_stood: std::sync::Arc<std::sync::atomic::AtomicBool>,
    }

    impl<S: EpochSource + Send + Sync> Auditor for BurnFirst<S> {
        async fn audit(&self, key: i64, force_fail: bool) -> Result<(), SignerError> {
            let stored = self.inner.chain.weights(NETUID, Uid::new(1)).await.unwrap();
            let burn = stored == burn_row();
            self.burn_stood.store(burn, std::sync::atomic::Ordering::SeqCst);
            self.inner.audit(key, force_fail).await
        }
    }

    pub async fn mode_b_a_restart_before_the_audit_writes_the_burn_before_auditing_then_sends_the_row<
        L: Ledger,
    >(
        w: &World<L>,
    ) {
        // Codex (restart-replan): the recovery audit takes minutes; the last epoch's real row must
        // not stand meanwhile.
        let fake = &w.fake;
        let ours = w.ours();
        let real = sn46_types::epoch::WeightRow::for_mode(
            ConsensusMode::Null,
            vec![(Uid::new(5), 65_535)],
            (Uid::new(0), 1),
        )
        .unwrap();
        ours.set_weights(NETUID, &real).await.unwrap();
        fake.set_rate_limit(1_000); // neither the burn nor a row goes before the restart
        let mut first = w.primary_audited_by(Broken, Faults::default(), config());
        let _ = w.tick(&mut first).await;
        w.ledger.settle(&[(1, 1_000)]).await;
        fake.advance(fake.blocks_to_epoch());
        let _ = w.tick(&mut first).await; // closed and stored; the audit cannot run
        drop(first);
        fake.set_rate_limit(12);
        let burn_stood = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let auditor = BurnFirst { inner: w.auditor(), burn_stood: burn_stood.clone() };
        let mut second = w.primary_audited_by(auditor, Faults::default(), config());
        let mut landed = false;
        while fake.blocks_to_epoch() > 2 {
            let _ = w.tick(&mut second).await;
            if w.pays_the_miner().await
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
        assert!(
            burn_stood.load(std::sync::atomic::Ordering::SeqCst),
            "burn written before the audit"
        );
        assert!(landed, "the audited row was sent in its epoch");
    }

    /// Whether the row at the head pays the miner, read at the head block (not through `weights`,
    /// whose stale-read knob is for the signer's own reads).
    async fn pays_at_head<L: Ledger>(w: &World<L>) -> bool {
        let ours = w.ours();
        let head = ours.head().await.unwrap().block;
        let stored = ours.weights_at(NETUID, Uid::new(1), head).await.unwrap();
        stored.iter().any(|(uid, w)| *uid == Uid::new(5) && *w > 0)
    }

    pub async fn mode_b_a_read_back_from_a_node_one_write_behind_is_not_a_mismatch<L: Ledger>(
        w: &World<L>,
    ) {
        // Mainnet 5 Dec 17:32: the audited row landed and was stored as sent, but the read-back hit
        // a node behind the entrypoint's load balancer, read the burn row, and the signer owed the
        // burn back just before the boundary that would have paid the row.
        let fake = &w.fake;
        let mut p = w.primary(Faults::default());
        w.tick(&mut p).await.unwrap();
        w.ledger.settle(&[(1, 1_000)]).await;
        fake.advance(fake.blocks_to_epoch());
        w.tick(&mut p).await.unwrap(); // the boundary: burn, close, audit, plan
        let mut landed = false;
        while fake.blocks_to_epoch() > 2 {
            fake.stale_weight_reads(1); // a head read of the row answers one write behind
            let _ = w.tick(&mut p).await;
            if pays_at_head(w).await {
                landed = true;
                break;
            }
            fake.advance(1);
        }
        assert!(landed, "the row was sent");
        fake.stale_weight_reads(0);
        while fake.blocks_to_epoch() > 1 {
            let _ = w.tick(&mut p).await;
            fake.advance(1);
        }
        assert!(pays_at_head(w).await, "the row still stands at the boundary");
    }
}
