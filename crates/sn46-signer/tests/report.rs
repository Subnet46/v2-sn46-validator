//! What a tick reports (`sn46_signer::cycle::report`): every operation with its own outcome, the
//! log lines made from them, and the outage count. On the ledger in memory and the fake chain,
//! which prunes old blocks and takes runtime upgrades as a node does.

mod world;

use sn46_chain::{ClientError, Refusal, Runtime};
use sn46_epoch::EpochError;
use sn46_log::events::EpochEvent;
use sn46_signer::SignerError;
use sn46_signer::cycle::Faults;
use sn46_signer::cycle::report::{Operation, Outages, Outcome, TickReport, Wait, Why};
use sn46_signer::health::restart_welcome;
use sn46_types::ids::Uid;
use world::common::{self, config};
use world::{InProcess, Ledger, Mem, TestPrimary, World, burn_row, first_failure, no_quote};

/// The tick's log lines, each as its event's name, its `why` and its detail.
fn lines(report: &TickReport) -> Vec<String> {
    let line = |event: &EpochEvent| match event {
        EpochEvent::SettleFailed { why, detail, .. } => {
            format!("settle_failed {why} {}", detail.as_str())
        }
        EpochEvent::CloseFailed { why, detail, .. } => {
            format!("close_failed {why} {}", detail.as_str())
        }
        EpochEvent::AuditFailed { why, detail, .. } => {
            format!("audit_failed {why} {}", detail.as_str())
        }
        EpochEvent::SendFailed { why, detail, .. } => {
            format!("send_failed {why} {}", detail.as_str())
        }
        EpochEvent::CloseWaiting { why, .. } => format!("close_waiting {why}"),
        EpochEvent::ChainUnavailable { detail } => format!("chain_unavailable {}", detail.as_str()),
        EpochEvent::ChainSettingChanged { what } => format!("chain_setting_changed {what}"),
        _ => "another event".to_owned(),
    };
    report.events().iter().map(line).collect()
}

fn why(report: &TickReport, operation: Operation) -> Option<Why> {
    report.step(operation).outcome.failure().map(sn46_signer::cycle::report::Failure::why)
}

/// A primary whose first close (1,000 units owed to the miner) is stored, audited and sent, and
/// waits for its payment: the key of that epoch.
async fn sent_and_unpaid(w: &World<Mem>) -> (TestPrimary<Mem>, i64) {
    let mut p = w.primary(Faults::default());
    w.tick(&mut p).await.unwrap();
    w.ledger.settle(&[(1, 1_000)]).await;
    w.next_epoch(&mut p).await;
    assert!(w.pays_the_miner().await, "the row is on chain");
    let key = w.latest_key().await;
    assert!(!w.settled(key).await);
    (p, key)
}

/// The chain runs `epochs` epochs on with nobody ticking.
fn epochs_pass(w: &World<Mem>, epochs: u32) {
    for _ in 0..epochs {
        w.fake.advance(w.fake.blocks_to_epoch());
    }
}

#[tokio::test]
async fn settle_failing_while_a_close_is_due_reports_both() {
    let w = World::mem();
    let (mut p, key) = sent_and_unpaid(&w).await;
    // The loop stalls for five epochs, and the node holds only its last 60 blocks.
    epochs_pass(&w, 5);
    w.fake.keep_blocks(60);
    let report = w.report(&mut p).await;
    // The settlement cannot read the block that paid the row; the close of the epoch that ended
    // is due in the same tick and waits for that settlement. Both are in the report.
    let failure = report.settle.outcome.failure().expect("the settlement failed");
    assert!(failure.error.is_outage(), "the client answers a pruned read as a node that is down");
    assert!(failure.pruned_behind.is_some_and(|behind| behind >= 160), "{failure:?}");
    assert_eq!(why(&report, Operation::Settle), Some(Why::PrunedRead));
    assert_eq!(report.close.outcome, Outcome::Waiting(Wait::PreviousUnsettled));
    assert_eq!(report.safety_burn.outcome, Outcome::Done, "the burn row went back all the same");
    assert_eq!(w.our_row().await, burn_row());
    assert_eq!(report.failures().count(), 1, "{report:?}");
    // What dev's tick returned was the settlement's error alone, logged as `chain unavailable`.
    let dev = Err(SignerError::Epoch(EpochError::Chain(ClientError::Unavailable)));
    assert_eq!(first_failure(&report), dev);
    let lines = lines(&report);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].starts_with("settle_failed pruned_read"), "{lines:?}");
    assert!(lines[0].contains("settle reads a block 2") && lines[0].contains("blocks behind"));
    assert_eq!(lines[1], "close_waiting previous_unsettled");
    // One outage a tick, however it is named: the reconnect comes as soon as before.
    let mut outages = Outages::new(5);
    outages.note(&report);
    assert_eq!(outages.seen(), 1);
    assert!(!w.settled(key).await);
}

/// Codex review of deepen, finding 1: the epoch a tick's report is named by starts a block
/// before the last boundary. A start late in an epoch, on a node that no longer holds that block
/// and with no archive, failed the tick at its first read, every tick: no recovery, and no
/// safety burn over the predecessor's real row.
#[tokio::test]
async fn a_start_late_in_the_epoch_without_an_archive_still_writes_the_safety_burn() {
    let w = World::mem();
    let (first, key) = sent_and_unpaid(&w).await;
    drop(first);
    epochs_pass(&w, 2);
    w.fake.advance(30);
    w.fake.keep_blocks(20);
    assert!(w.pays_the_miner().await, "the predecessor's real row still stands");
    let mut second = w.primary(Faults::default());
    let report = w.report(&mut second).await;
    assert_eq!(report.subnet.outcome, Outcome::Done, "the head's parameters were read");
    assert_eq!(report.safety_burn.outcome, Outcome::Done, "{report:?}");
    assert_eq!(w.our_row().await, burn_row());
    assert!(report.recovery.outcome.failure().is_some(), "the rebuild still needs old blocks");
    assert!(!w.settled(key).await);
}

/// Codex review of deepen, finding 13: after a recovery that failed, the tick asked the ledger
/// for the latest summary once more, only to name its report, before it wrote the safety burn:
/// with control timing out that is another minute of the predecessor's real row standing.
#[tokio::test]
async fn a_failed_recovery_writes_the_safety_burn_before_it_asks_what_it_was_about() {
    let w = World::mem();
    let (first, _) = sent_and_unpaid(&w).await;
    drop(first);
    epochs_pass(&w, 1);
    w.fake.advance(10);
    w.ledger_down(true);
    let mut second = w.primary(Faults::default());
    let report = w.report(&mut second).await;
    assert!(report.recovery.outcome.failure().is_some(), "{report:?}");
    assert_eq!(report.safety_burn.outcome, Outcome::Done);
    let rows = w.rows_at_refusals();
    assert_eq!(rows.len(), 2, "the recovery's read, then the one that names the report");
    assert_ne!(rows[0], burn_row(), "the real row stood when the recovery began");
    assert_eq!(rows[1], burn_row(), "the burn row was on chain before the report was named");
}

#[tokio::test]
async fn an_outage_counts_once_a_tick_and_a_tick_without_one_starts_over() {
    let w = World::mem();
    let (mut p, _) = sent_and_unpaid(&w).await;
    let mut outages = Outages::new(5);
    w.fake.set_available(false);
    for tick in 1..=5u32 {
        let report = w.report(&mut p).await;
        assert_eq!(why(&report, Operation::Subnet), Some(Why::ChainUnavailable));
        let lines = lines(&report);
        assert_eq!(lines, ["chain_unavailable chain unavailable: subnet read"], "{lines:?}");
        outages.note(&report);
        assert_eq!(outages.seen(), tick);
        assert_eq!(outages.due(), tick == 5, "the connection is made anew after five");
    }
    w.fake.set_available(true);
    let report = w.report(&mut p).await;
    outages.note(&report);
    assert_eq!((outages.seen(), report.failures().count()), (0, 0), "{report:?}");
}

#[tokio::test]
async fn restart_beyond_the_pruning_horizon_settles_through_the_archive() {
    let w = World::mem();
    let (first, key) = sent_and_unpaid(&w).await;
    drop(first);
    // Down for 300 blocks; the node keeps 128, an archive node the rest.
    epochs_pass(&w, 7);
    w.fake.advance(20);
    w.fake.keep_blocks(128).with_archive();
    let mut second = w.primary(Faults::default());
    let report = w.report(&mut second).await;
    assert_eq!(report.failures().count(), 0, "{report:?}");
    assert_eq!(report.recovery.outcome, Outcome::Done);
    assert_eq!(report.settle.outcome, Outcome::Done, "settled at the block that paid, long ago");
    assert!(w.settled(key).await);
    let line = *second.last_settlement().unwrap().lines.first().unwrap();
    assert!(line.credited.get() > 0, "against what the chain credited there: {line:?}");
}

#[tokio::test]
async fn restart_without_archive_names_the_pruned_read() {
    let w = World::mem();
    let (first, key) = sent_and_unpaid(&w).await;
    drop(first);
    epochs_pass(&w, 7);
    w.fake.advance(20);
    w.fake.keep_blocks(128);
    let mut second = w.primary(Faults::default());
    let report = w.report(&mut second).await;
    // The recovery rebuilds the stored close from the chain at its epoch's end, 300 blocks back.
    let failure = report.recovery.outcome.failure().expect("the recovery failed");
    assert!(failure.pruned_behind.is_some_and(|behind| behind >= 300), "{failure:?}");
    assert_eq!(why(&report, Operation::Recovery), Some(Why::PrunedRead));
    let lines = lines(&report);
    assert_eq!(lines.len(), 1, "one line, and not a bare chain outage: {lines:?}");
    assert!(lines[0].starts_with("settle_failed pruned_read"), "{lines:?}");
    assert!(lines[0].contains("recovery reads a block 3"), "the operation and the age: {lines:?}");
    assert!(lines[0].contains("no archive node answered"), "{lines:?}");
    // The burn row does not wait for it, and the settlement stays owed.
    assert_eq!(report.safety_burn.outcome, Outcome::Done);
    assert_eq!(w.our_row().await, burn_row());
    assert!(!w.settled(key).await);
    // With an archive node configured the same signer recovers and settles.
    w.fake.with_archive();
    w.fake.advance(6);
    let report = w.report(&mut second).await;
    assert_eq!(report.failures().count(), 0, "{report:?}");
    assert!(w.settled(key).await);
}

#[tokio::test]
async fn an_unsettled_previous_epoch_is_named_not_chain_unavailable() {
    let w = World::mem();
    let (mut p, key) = sent_and_unpaid(&w).await;
    w.ledger.settle(&[(2, 500)]).await;
    // The row is paid, and the ledger refuses its payout lines.
    w.refuse_payouts(true);
    w.fake.advance(w.fake.blocks_to_epoch());
    let report = w.report(&mut p).await;
    assert_eq!(why(&report, Operation::Settle), Some(Why::Ledger));
    assert_eq!(report.close.outcome, Outcome::Waiting(Wait::PreviousUnsettled));
    let lines = lines(&report);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].starts_with("settle_failed ledger"), "{lines:?}");
    assert_eq!(lines[1], "close_waiting previous_unsettled");
    let mut outages = Outages::new(5);
    outages.note(&report);
    assert_eq!(outages.seen(), 0, "no node outage: nothing to reconnect");
    // Once the ledger takes the lines, the same epoch is settled and its close stored and sent.
    w.refuse_payouts(false);
    w.fake.advance(6);
    let report = w.report(&mut p).await;
    assert_eq!(report.failures().count(), 0, "{report:?}");
    assert_eq!((&report.settle.outcome, &report.close.outcome), (&Outcome::Done, &Outcome::Done));
    assert_eq!(report.send.outcome, Outcome::Done);
    assert!(w.settled(key).await && w.latest_key().await > key);
}

#[tokio::test]
async fn a_ledger_failure_and_a_send_failure_on_one_tick_are_both_reported_then_recovered() {
    let w = World::mem_on(common::chain_with_a_rival());
    let mut p = w.primary(Faults::default());
    w.tick(&mut p).await.unwrap();
    // An epoch with no work: its close has no lines, and its burn row counts as sent.
    w.next_epoch(&mut p).await;
    let empty = w.latest_key().await;
    w.ledger.settle(&[(1, 1_000)]).await;
    // At the next boundary the ledger refuses that epoch's (no) payout lines. The close does not
    // wait for it (nothing is carried from a summary with no lines) and is planned.
    w.refuse_payouts(true);
    w.fake.advance(w.fake.blocks_to_epoch());
    let report = w.report(&mut p).await;
    assert_eq!(why(&report, Operation::Settle), Some(Why::Ledger), "{report:?}");
    assert_eq!((&report.close.outcome, &report.audit.outcome), (&Outcome::Done, &Outcome::Done));
    assert_eq!(report.send.outcome, Outcome::Waiting(Wait::RateLimit), "the burn went first");
    // Past the rate limit the other validator leads the stake, and the chain takes no row of ours:
    // the send fails on the same tick the settlement fails again.
    w.fake.advance(6);
    w.fake.set_stake(Uid::new(2), 2_000_000);
    let report = w.report(&mut p).await;
    assert_eq!(why(&report, Operation::Settle), Some(Why::Ledger), "{report:?}");
    let refused = ClientError::Refused(Refusal::NotPermitted);
    assert_eq!(report.send.outcome, Outcome::failed(SignerError::Chain(refused)), "{report:?}");
    assert_eq!(report.failures().count(), 2, "{report:?}");
    let lines = lines(&report);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].starts_with("settle_failed ledger"), "{lines:?}");
    assert!(lines[1].starts_with("send_failed chain"), "{lines:?}");
    let mut outages = Outages::new(5);
    outages.note(&report);
    assert_eq!(outages.seen(), 0, "neither is a node outage");
    // Both pass at the next tick: the lines are stored and the planned row goes out.
    w.refuse_payouts(false);
    w.fake.set_stake(Uid::new(2), 1);
    w.fake.advance(1);
    let report = w.report(&mut p).await;
    assert_eq!(report.failures().count(), 0, "{report:?}");
    assert_eq!((&report.settle.outcome, &report.send.outcome), (&Outcome::Done, &Outcome::Done));
    assert!(w.pays_the_miner().await);
    assert!(w.latest_key().await > empty);
}

#[tokio::test]
async fn quote_outage_at_a_boundary_waits_and_burns() {
    let w = World::mem();
    let mut p = w.primary(Faults::default());
    w.tick(&mut p).await.unwrap();
    w.ledger.settle(&[(1, 1_000)]).await;
    p.price = no_quote();
    w.fake.advance(w.fake.blocks_to_epoch());
    let report = w.report(&mut p).await;
    assert_eq!(report.close.outcome, Outcome::Waiting(Wait::Quote));
    assert_eq!(report.failures().count(), 0, "a wait is not a failure: {report:?}");
    assert_eq!(lines(&report), ["close_waiting quote"]);
    assert_eq!(w.our_row().await, burn_row(), "the burn row covers the epoch meanwhile");
    assert!(p.state().pending_close().is_some_and(|close| close.tried));
    // The quote is back within the epoch: the close is stored and its row sent.
    p.price = common::quote();
    w.fake.advance(6);
    let report = w.report(&mut p).await;
    assert_eq!(report.close.outcome, Outcome::Done);
    w.fake.advance(6);
    w.tick(&mut p).await.unwrap();
    assert!(w.pays_the_miner().await);
}

#[tokio::test]
async fn a_rebuilt_close_needs_no_fresh_quote() {
    let w = World::mem();
    let mut first = w.primary(Faults::default());
    w.tick(&mut first).await.unwrap();
    w.ledger.settle(&[(1, 1_000)]).await;
    w.fake.advance(w.fake.blocks_to_epoch());
    // Closed and audited; the predecessor stops before the row is sent.
    let report = w.report(&mut first).await;
    assert_eq!((&report.close.outcome, &report.audit.outcome), (&Outcome::Done, &Outcome::Done));
    assert_eq!(report.send.outcome, Outcome::Waiting(Wait::RateLimit));
    drop(first);
    // Its successor has no quote at all: the stored close is rebuilt at its own price, planned
    // again and sent in its epoch.
    let mut second = w.primary(Faults::default());
    second.price = no_quote();
    w.fake.advance(6);
    let report = w.report(&mut second).await;
    assert_eq!(report.failures().count(), 0, "{report:?}");
    assert_eq!((&report.recovery.outcome, &report.send.outcome), (&Outcome::Done, &Outcome::Done));
    assert!(w.pays_the_miner().await);
}

#[tokio::test]
async fn settling_an_audited_hash_needs_no_quote() {
    let w = World::mem();
    let (mut p, key) = sent_and_unpaid(&w).await;
    // No quote from here on: the row's settlement goes through, the close of the next epoch waits.
    p.price = no_quote();
    w.fake.advance(w.fake.blocks_to_epoch());
    let report = w.report(&mut p).await;
    assert_eq!(report.settle.outcome, Outcome::Done);
    assert_eq!(report.close.outcome, Outcome::Waiting(Wait::Quote));
    assert!(w.settled(key).await);
}

#[tokio::test]
async fn a_first_audit_without_a_quote_fails() {
    first_audit_without_a_quote(&World::mem()).await;
}

/// The same with the signer and the auditor on control's endpoint, each with its own key.
#[tokio::test(flavor = "multi_thread")]
async fn a_first_audit_without_a_quote_fails_through_the_endpoint() {
    first_audit_without_a_quote(&World::http().await).await;
}

async fn first_audit_without_a_quote<L: Ledger>(w: &World<L>) {
    // The auditor got no TAO price: it cannot check the summary's, so it signs no ok.
    let auditor = InProcess { tao_usd_cents: None, ..w.auditor() };
    let mut p = w.primary_audited_by(auditor, Faults::default(), config());
    w.tick(&mut p).await.unwrap();
    w.ledger.settle(&[(1, 1_000)]).await;
    w.fake.advance(w.fake.blocks_to_epoch());
    let report = w.report(&mut p).await;
    assert_eq!(report.close.outcome, Outcome::Done);
    let why = "the auditor got no TAO/USD quote";
    assert_eq!(report.audit.outcome, Outcome::failed(SignerError::AuditRefused(why.into())));
    let lines = lines(&report);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].starts_with("audit_failed audit_refused"), "{lines:?}");
    w.fake.advance(6);
    w.tick(&mut p).await.unwrap();
    assert_eq!(w.our_row().await, burn_row(), "the burn row is what goes out");
}

/// Mode A: the signer's `AuditFailed` says why the auditor refused, in the verdict's own words
/// (control's `audit_verdicts.reason`), not only that it did.
#[tokio::test]
async fn an_audit_failure_event_carries_the_verdicts_reason() {
    let fake = common::chain(sn46_types::epoch::ConsensusMode::Yuma, true);
    fake.set_tempo(360);
    let w = World::mem_on(fake);
    let auditor = InProcess { tao_usd_cents: None, ..w.auditor() };
    let mut p = w.primary_audited_by(auditor, Faults::default(), config());
    w.tick(&mut p).await.unwrap();
    w.ledger.settle(&[(1, 1_000)]).await;
    w.fake.advance(w.fake.blocks_to_epoch());
    let report = w.report(&mut p).await;
    let audit_failed: Vec<_> = report
        .events()
        .into_iter()
        .filter_map(|event| match event {
            EpochEvent::AuditFailed { why, detail, .. } => Some((why, detail)),
            _ => None,
        })
        .collect();
    let [(why, detail)] = audit_failed.as_slice() else { panic!("{report:?}") };
    assert_eq!(*why, "audit_refused");
    assert!(detail.as_str().ends_with("the auditor got no TAO/USD quote"), "{detail:?}");
}

#[tokio::test]
async fn upgrade_between_paying_block_and_head() {
    let w = World::mem();
    let (mut p, key) = sent_and_unpaid(&w).await;
    // The row is paid, and three blocks on a runtime upgrade changes an item the client uses.
    w.fake.advance(w.fake.blocks_to_epoch());
    w.fake.advance(3);
    w.fake.upgrade(Runtime { spec_version: 498 }, Some("Weights"));
    let report = w.report(&mut p).await;
    assert_eq!(why(&report, Operation::Subnet), Some(Why::RuntimeChanged));
    // This release can do nothing more on this chain: the updater may restart it at once, though
    // a row is held and the tick failed, onto a release made for the runtime.
    assert!(report.runtime_changed());
    assert!(restart_welcome(report.runtime_changed(), p.state().restart_welcome(), None));
    assert_eq!(lines(&report), ["chain_setting_changed Weights"], "named, and no outage");
    let mut outages = Outages::new(5);
    outages.note(&report);
    assert_eq!(outages.seen(), 0);
    assert!(!w.settled(key).await);
    // A release made for the new runtime is installed: the paying block, under the old runtime,
    // is read and the epoch settled.
    w.fake.advance(3);
    w.fake.upgrade(Runtime { spec_version: 499 }, None);
    let report = w.report(&mut p).await;
    assert_eq!(report.settle.outcome, Outcome::Done, "{report:?}");
    assert!(w.settled(key).await);
    assert!(!report.runtime_changed());
}

/// A restart is welcome when nothing is held and the boundary is not near, and at once when the
/// runtime left the release behind; a node that only does not answer welcomes none.
#[test]
fn a_restart_is_welcome_away_from_a_boundary_or_when_the_runtime_left_the_release_behind() {
    use sn46_signer::health::View;
    let far = Some(View { head: 1_005, last_epoch: 1_000, tempo: 360 });
    let near = Some(View { head: 1_359, last_epoch: 1_000, tempo: 360 });
    assert!(restart_welcome(false, true, far));
    assert!(!restart_welcome(false, true, near));
    assert!(
        !restart_welcome(false, false, far),
        "a close owed, a row to send, a commit to journal"
    );
    assert!(!restart_welcome(false, true, None), "the head was not read");
    assert!(restart_welcome(true, false, None));
    assert!(restart_welcome(true, true, near));
}
