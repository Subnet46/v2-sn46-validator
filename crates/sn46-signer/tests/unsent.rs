//! Mode A, a closed and audited row that is never sent (issue 03 of the deepen run): a close that
//! lands after its send window, and a row a restart does not plan again. Each is logged as
//! `SendFailed` with its own `why`, and the updater's report names the send `unsent`, not `-`.

mod world;

use std::sync::atomic::{AtomicBool, Ordering};

use sn46_chain::fake::FakeChain;
use sn46_log::events::EpochEvent;
use sn46_signer::SignerError;
use sn46_signer::cycle::Faults;
use sn46_signer::cycle::audit::Auditor;
use sn46_signer::cycle::report::{Outcome, Unsent};
use sn46_signer::health::{Report, Role};
use sn46_types::epoch::ConsensusMode;
use world::{InProcess, Ledger as _, Mem, World, common};

const REV: [u8; 20] = [0xab; 20];

/// The fake chain under Yuma with commit-reveal, an epoch long enough for drand's margins.
fn mode_a() -> FakeChain {
    let fake = common::chain(ConsensusMode::Yuma, true);
    fake.set_tempo(360);
    fake
}

/// The in-process auditor, after whose first audit the chain does `then` (once).
struct Then<F> {
    inner: InProcess<<Mem as world::Ledger>::Source>,
    then: F,
    done: AtomicBool,
}

impl<F: Fn()> Auditor for Then<F> {
    async fn audit(&self, key: i64, force_fail: bool) -> Result<(), SignerError> {
        let audited = self.inner.audit(key, force_fail).await;
        if !self.done.swap(true, Ordering::AcqRel) {
            (self.then)();
        }
        audited
    }
}

/// The report's words after the role.
fn tail(report: &Report) -> String {
    let text = report.text();
    let prefix = format!("v3 {} primary ", "ab".repeat(20));
    text.strip_prefix(&prefix).unwrap().trim_end().to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_close_landing_after_its_send_window_is_reported_and_logged() {
    let w = World::mem_on(mode_a());
    // The audit takes the rest of the epoch: the close is stored and audited after the boundary
    // that ends its send window.
    let fake = w.fake.clone();
    let then = move || fake.advance(fake.blocks_to_epoch());
    let auditor = Then { inner: w.auditor(), then, done: AtomicBool::new(false) };
    let mut p = w.primary_audited_by(auditor, Faults::default(), common::config());
    w.tick(&mut p).await.unwrap();
    w.ledger.settle(&[(1, 1_000)]).await;
    w.fake.advance(w.fake.blocks_to_epoch());
    let tick = w.report(&mut p).await;
    let epoch = w.latest_epoch().await;
    assert_eq!((&tick.close.outcome, &tick.audit.outcome), (&Outcome::Done, &Outcome::Done));
    assert_eq!(tick.send.outcome, Outcome::Unsent(Unsent::TooLate), "{tick:?}");
    assert_eq!(tick.send.epoch, Some(epoch));
    assert_eq!(tick.failures().count(), 0, "decided, not a failed operation");
    let held = p.state().sent().expect("kept for its settlement");
    assert!(held.commit.is_none(), "nothing was committed for it");
    let log = w.logged(&EpochEvent::ChainChecks { mode: "mark" }, "chain checks mode");
    let line = log.lines().find(|l| l.contains("event=SendFailed")).expect("logged");
    assert!(line.contains("why=too_late") && line.contains("send window"), "{line}");
    let mut r = Report::new(REV, Role::Primary, 0);
    r.tick_end(1, &tick, true);
    assert_eq!(tail(&r), format!("wait 1 ok 1 1 0 - {} ok ok unsent", epoch.end().get()));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_row_not_replanned_after_a_restart_is_logged() {
    let w = World::mem_on(mode_a());
    // The node goes away once the close is audited: its commit is never sent.
    let fake = w.fake.clone();
    let then = move || fake.set_available(false);
    let auditor = Then { inner: w.auditor(), then, done: AtomicBool::new(false) };
    let mut first = w.primary_audited_by(auditor, Faults::default(), common::config());
    w.tick(&mut first).await.unwrap();
    w.ledger.settle(&[(1, 1_000)]).await;
    w.fake.advance(w.fake.blocks_to_epoch());
    let tick = w.report(&mut first).await;
    assert_eq!(tick.audit.outcome, Outcome::Done);
    assert!(tick.send.outcome.failure().is_some(), "{tick:?}");
    let epoch = w.latest_epoch().await;
    drop(first);
    // A restart within the epoch the row is sent in.
    w.fake.set_available(true);
    w.fake.advance(6);
    let mut second = w.primary(Faults::default());
    let tick = w.report(&mut second).await;
    assert_eq!(tick.recovery.outcome, Outcome::Done, "{tick:?}");
    assert_eq!(tick.send.outcome, Outcome::Unsent(Unsent::NotReplanned), "{tick:?}");
    assert_eq!(tick.send.epoch, Some(epoch));
    assert!(second.state().planned().is_none(), "mode A plans nothing again");
    let log = w.logged(&EpochEvent::ChainChecks { mode: "mark" }, "chain checks mode");
    let line = log.lines().find(|l| l.contains("event=SendFailed")).expect("logged");
    assert!(line.contains("why=not_replanned"), "{line}");
    let mut r = Report::new(REV, Role::Primary, 0);
    r.tick_end(1, &tick, false);
    assert!(tail(&r).ends_with(&format!(" {} - - unsent", epoch.end().get())), "{}", tail(&r));
}

/// Issue 07: a late close, audited, and the process stopped before its send step said
/// `too_late` (the node is away for that step here). The start finds the row closed, not
/// committed, and the chain past its send window: it says `too_late` itself, in the log and the
/// report, instead of nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_close_stopped_before_its_too_late_is_logged_at_the_start() {
    let w = World::mem_on(mode_a());
    // The audit takes the rest of the epoch, and the node goes away before the send step.
    let fake = w.fake.clone();
    let then = move || {
        fake.advance(fake.blocks_to_epoch());
        fake.set_available(false);
    };
    let auditor = Then { inner: w.auditor(), then, done: AtomicBool::new(false) };
    let mut first = w.primary_audited_by(auditor, Faults::default(), common::config());
    w.tick(&mut first).await.unwrap();
    w.ledger.settle(&[(1, 1_000)]).await;
    w.fake.advance(w.fake.blocks_to_epoch());
    let tick = w.report(&mut first).await;
    assert_eq!(tick.audit.outcome, Outcome::Done, "{tick:?}");
    assert!(!matches!(tick.send.outcome, Outcome::Unsent(_)), "not decided: {tick:?}");
    let epoch = w.latest_epoch().await;
    drop(first);
    w.fake.set_available(true);
    w.fake.advance(6);
    let mut second = w.primary(Faults::default());
    let tick = w.report(&mut second).await;
    assert_eq!(tick.recovery.outcome, Outcome::Done, "{tick:?}");
    assert_eq!(tick.send.outcome, Outcome::Unsent(Unsent::TooLate), "{tick:?}");
    assert_eq!(tick.send.epoch, Some(epoch));
    let log = w.logged(&EpochEvent::ChainChecks { mode: "mark" }, "chain checks mode");
    let line = log.lines().find(|l| l.contains("event=SendFailed")).expect("logged");
    assert!(line.contains("why=too_late"), "{line}");
    let mut r = Report::new(REV, Role::Primary, 0);
    r.tick_end(1, &tick, false);
    assert!(tail(&r).ends_with(&format!(" {} - - unsent", epoch.end().get())), "{}", tail(&r));
}

/// A late close of a row with work, audited, and the process stopped before its send step (the
/// node away for that step): the first primary, its key. The chain is then at the boundary that
/// ends the row's send window.
async fn late_close_stopped(w: &World<Mem>) -> sn46_types::ids::EpochId {
    let fake = w.fake.clone();
    let then = move || {
        fake.advance(fake.blocks_to_epoch());
        fake.set_available(false);
    };
    let auditor = Then { inner: w.auditor(), then, done: AtomicBool::new(false) };
    let mut first = w.primary_audited_by(auditor, Faults::default(), common::config());
    w.tick(&mut first).await.unwrap();
    w.ledger.settle(&[(1, 1_000_000)]).await;
    w.fake.advance(w.fake.blocks_to_epoch());
    let tick = w.report(&mut first).await;
    assert_eq!(tick.audit.outcome, Outcome::Done, "{tick:?}");
    assert!(!matches!(tick.send.outcome, Outcome::Unsent(_)), "not decided: {tick:?}");
    w.fake.set_available(true);
    w.latest_epoch().await
}

/// The `SendFailed` lines logged so far.
fn send_failed(w: &World<Mem>) -> Vec<String> {
    let log = w.logged(&EpochEvent::ChainChecks { mode: "mark" }, "chain checks mode");
    log.lines().filter(|l| l.contains("event=SendFailed")).map(str::to_owned).collect()
}

/// Codex pass 5: the start after a late close comes past its send window with the ledger out of
/// reach: the recovery fails and the safety burn is committed. Our last write is now that burn,
/// whose reveal is a whole epoch away; the row's own window revealed nothing, so the next tick's
/// recovery says `too_late`, not "may still reveal".
#[tokio::test(flavor = "multi_thread")]
async fn a_safety_burn_after_a_late_close_does_not_hide_its_too_late() {
    let w = World::mem_on(mode_a());
    let epoch = late_close_stopped(&w).await;
    w.fake.advance(10);
    w.ledger_down(true);
    let mut second = w.primary(Faults::default());
    let tick = w.report(&mut second).await;
    assert!(tick.recovery.outcome.failure().is_some(), "{tick:?}");
    assert_eq!(tick.safety_burn.outcome, Outcome::Done, "{tick:?}");
    w.ledger_down(false);
    w.fake.advance(1);
    let tick = w.report(&mut second).await;
    assert_eq!(tick.recovery.outcome, Outcome::Done, "{tick:?}");
    assert_eq!(tick.send.outcome, Outcome::Unsent(Unsent::TooLate), "{tick:?}");
    assert_eq!(tick.send.epoch, Some(epoch));
    assert_eq!(send_failed(&w).len(), 1, "{:?}", send_failed(&w));
}

/// Codex pass 5: the reveal lag of the DO localnet (1 block): the burn before the row revealed
/// just after the row's claim epoch, so our last write is after it. The start comes after the
/// boundary that ends the row's send window but before that boundary's reveal blocks are over:
/// nothing is said yet, and `too_late` is said, once, when they are.
#[tokio::test(flavor = "multi_thread")]
async fn a_start_inside_the_reveal_window_says_too_late_once_the_window_ends() {
    let fake = mode_a();
    fake.set_reveal_lag(1);
    let w = World::mem_on(fake);
    let epoch = late_close_stopped(&w).await;
    w.fake.advance(6);
    let mut second = w.primary(Faults::default());
    let tick = w.report(&mut second).await;
    assert_eq!(tick.recovery.outcome, Outcome::Done, "{tick:?}");
    assert!(!matches!(tick.send.outcome, Outcome::Unsent(_)), "not yet: {tick:?}");
    assert!(send_failed(&w).is_empty());
    let mut decided = Vec::new();
    for _ in 0..12 {
        w.fake.advance(1);
        let tick = w.report(&mut second).await;
        if tick.send.outcome == Outcome::Unsent(Unsent::TooLate) {
            decided.push(tick.send.epoch);
        }
    }
    assert_eq!(decided, [Some(epoch)]);
    let lines = send_failed(&w);
    assert!(lines.len() == 1 && lines[0].contains("why=too_late"), "{lines:?}");
}
