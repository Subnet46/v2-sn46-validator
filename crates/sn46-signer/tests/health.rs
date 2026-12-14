//! The report the updater reads (`sn46_signer::health`): its line as real ticks decide a
//! boundary's close, audit and send, the restart window, the watchdog's boundaries, the lock.

mod world;

use sn46_signer::cycle::Faults;
use sn46_signer::cycle::report::{Outcome, TickReport, Wait};
use sn46_signer::health::{
    Boundaries, Boundary, Decision, Report, Role, RunDir, View, restart_ok, window_blocks,
};
use world::{Ledger as _, Mem, TestPrimary, World, no_quote};

const REV: [u8; 20] = [0xab; 20];

fn hex() -> String {
    "ab".repeat(20)
}

/// The words of the line after its revision and role.
fn tail(report: &Report) -> String {
    let text = report.text();
    let prefix = format!("v3 {} primary ", hex());
    text.strip_prefix(&prefix).unwrap().trim_end().to_owned()
}

/// A primary past its first tick, with 1,000 units of work settled for the miner, the chain at
/// the next boundary: the tick there is the boundary's.
async fn at_a_boundary(w: &World<Mem>) -> TestPrimary<Mem> {
    let mut p = w.primary(Faults::default());
    w.tick(&mut p).await.unwrap();
    w.ledger.settle(&[(1, 1_000)]).await;
    w.fake.advance(w.fake.blocks_to_epoch());
    p
}

#[test]
fn the_line_follows_each_phase() {
    let mut r = Report::new(REV, Role::Primary, 1_000);
    assert_eq!(r.text(), format!("v3 {} primary wait 1000 none 0 0 0 - - - - -\n", hex()));
    r.begin(2_000);
    assert_eq!(tail(&r), "tick 2000 none 0 0 0 - - - - -");
    r.tick_end(3_000, &TickReport::default(), true);
    assert_eq!(tail(&r), "wait 3000 ok 3000 1 0 - - - - -", "a tick with nothing due is ok");
    r.begin(4_000);
    r.overrun(5_000);
    assert_eq!(tail(&r), "wait 5000 err 5000 0 1 5000 - - - -", "a tick past the bound failed");
    let mut w = Report::new(REV, Role::Watchdog, 5);
    w.begin(6);
    assert_eq!(w.text(), format!("v3 {} watchdog check 6 none 0 0 0 - - -\n", hex()));
    w.check_end(7, true, true, None);
    assert_eq!(w.text(), format!("v3 {} watchdog wait 7 ok 7 1 0 - - -\n", hex()));
    w.check_end(8, false, false, Some((7_200, false)));
    assert_eq!(w.text(), format!("v3 {} watchdog wait 8 err 8 0 0 8 7200 err\n", hex()));
    w.check_end(9, true, true, None);
    assert_eq!(w.text(), format!("v3 {} watchdog wait 9 ok 9 1 0 - 7200 err\n", hex()), "kept");
}

#[tokio::test]
async fn a_boundary_is_named_with_its_close_audit_and_send_as_each_is_decided() {
    let w = World::mem();
    let mut p = at_a_boundary(&w).await;
    let mut r = Report::new(REV, Role::Primary, 0);
    let tick = w.report(&mut p).await;
    assert_eq!(tick.send.outcome, Outcome::Waiting(Wait::RateLimit), "the burn went first");
    // The row is planned and not sent: a restart now is not welcome, wherever the boundary is.
    assert!(!p.state().restart_welcome());
    r.tick_end(1, &tick, false);
    let epoch = w.latest_epoch().await.end().get();
    // A send that waits for the rate limit has decided nothing, and the tick did not fail.
    assert_eq!(tail(&r), format!("wait 1 ok 1 0 0 - {epoch} ok ok -"));
    w.fake.advance(6);
    r.tick_end(2, &w.report(&mut p).await, true);
    assert_eq!(tail(&r), format!("wait 2 ok 2 1 0 - {epoch} ok ok ok"));
    assert!(p.state().restart_welcome(), "sent: nothing waits");
    let all = Some(Decision::Ok);
    assert_eq!(r.boundary(), Some(Boundary { epoch, close: all, audit: all, send: all }));
    assert!(w.pays_the_miner().await);
    // Ticks with nothing due keep what was decided.
    w.fake.advance(1);
    r.tick_end(3, &w.report(&mut p).await, true);
    assert_eq!(tail(&r), format!("wait 3 ok 3 1 0 - {epoch} ok ok ok"));
    // The next boundary starts afresh: nothing of the one before stands for it.
    w.ledger.settle(&[(2, 500)]).await;
    w.fake.advance(w.fake.blocks_to_epoch());
    r.tick_end(4, &w.report(&mut p).await, false);
    let next = w.latest_epoch().await.end().get();
    assert!(next > epoch);
    assert_eq!(tail(&r), format!("wait 4 ok 4 0 0 - {next} ok ok -"));
}

#[tokio::test]
async fn a_close_that_waits_decides_nothing_and_is_no_failed_tick() {
    let w = World::mem();
    let mut p = at_a_boundary(&w).await;
    p.price = no_quote();
    let mut r = Report::new(REV, Role::Primary, 0);
    let tick = w.report(&mut p).await;
    assert_eq!(tick.close.outcome, Outcome::Waiting(Wait::Quote));
    r.tick_end(1, &tick, false);
    assert_eq!(tail(&r), "wait 1 ok 1 0 0 - - - - -", "no boundary is named by a wait");
    assert_eq!(r.boundary(), None);
}

#[tokio::test]
async fn a_refused_audit_is_named_err_though_the_close_stored_and_the_burn_row_went() {
    let w = World::mem();
    let mut p = at_a_boundary(&w).await;
    p.faults.force_fail_audit = true;
    let mut r = Report::new(REV, Role::Primary, 0);
    r.tick_end(1, &w.report(&mut p).await, false);
    let epoch = w.latest_epoch().await.end().get();
    assert_eq!(tail(&r), format!("wait 1 err 1 0 0 1 {epoch} ok err -"));
    w.fake.advance(6);
    r.tick_end(2, &w.report(&mut p).await, true);
    // The next tick is ok and the (burn) row is sent: the audit's verdict still stands.
    assert_eq!(tail(&r), format!("wait 2 ok 2 1 0 - {epoch} ok err ok"));
    assert!(!w.pays_the_miner().await);
}

#[test]
fn a_restart_is_unwelcome_within_a_tick_and_a_start_of_the_boundary_or_a_third_of_the_epoch() {
    assert_eq!(window_blocks(1_800), 105, "21 minutes of 12 s blocks");
    assert_eq!(window_blocks(10), 3, "a third of a short epoch");
    // Tempo 1,800, last epoch at 1,000: the next boundary is at 2,800 (`next_boundary`).
    let at = |head| restart_ok(View { head, last_epoch: 1_000, tempo: 1_800 });
    assert!(at(1_010));
    assert!(at(2_694), "106 blocks before it");
    assert!(!at(2_695), "105 blocks before it");
    assert!(!at(2_799));
    assert!(!at(2_900), "an overdue epoch fires next block");
    assert!(!restart_ok(View { head: 5, last_epoch: 0, tempo: 0 }), "no epochs: never");
}

#[test]
fn the_watchdog_decides_a_boundary_ok_when_every_look_since_the_one_before_went_through() {
    let mut b = Boundaries::default();
    assert_eq!(b.look(Some(100), true), None, "the first epoch seen is not judged");
    assert_eq!(b.look(Some(100), true), None);
    assert_eq!(b.look(Some(140), true), Some((140, true)));
    assert_eq!(b.look(None, false), None, "a look that read nothing");
    assert_eq!(b.look(Some(140), true), None);
    assert_eq!(b.look(Some(180), true), Some((180, false)), "one look of the epoch failed");
    assert_eq!(b.look(Some(220), false), Some((220, false)), "the look at the boundary failed");
}

#[test]
fn the_report_is_replaced_whole_and_the_lock_is_seen_by_another_descriptor() {
    let dir = std::env::temp_dir().join(format!("sn46-health-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let run = RunDir::open(&dir, Role::Primary).unwrap();
    let mut r = Report::new([1; 20], Role::Primary, 1);
    run.write(&r).unwrap();
    r.begin(2);
    run.lock().unwrap();
    run.write(&r).unwrap();
    let text = std::fs::read_to_string(dir.join("report")).unwrap();
    assert!(text.contains(" primary tick 2 "), "{text}");
    // The updater opens the lock read-only and only tries it.
    let other = std::fs::File::open(dir.join("tick.lock")).unwrap();
    assert!(matches!(other.try_lock(), Err(std::fs::TryLockError::WouldBlock)));
    run.unlock().unwrap();
    other.try_lock().unwrap();
    other.unlock().unwrap();
    assert!(!dir.join(".report.tmp").exists());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Since when the rounds fail: the end of the first failed one, kept while they fail, cleared
/// by the first that goes through.
#[test]
fn the_line_says_since_when_rounds_fail_until_one_goes_through() {
    use sn46_signer::cycle::report::Step;
    let failed = || {
        let outcome = Outcome::failed(sn46_signer::SignerError::EmptyEpoch);
        TickReport { subnet: Step { epoch: None, outcome }, ..TickReport::default() }
    };
    let mut r = Report::new(REV, Role::Primary, 1_000);
    r.tick_end(2_000, &failed(), false);
    assert_eq!(tail(&r), "wait 2000 err 2000 0 0 2000 - - - -");
    r.tick_end(4_000, &failed(), false);
    assert_eq!(tail(&r), "wait 4000 err 4000 0 0 2000 - - - -", "since the first, not the last");
    r.begin(5_000);
    assert_eq!(tail(&r), "tick 5000 err 4000 0 0 2000 - - - -");
    r.tick_end(6_000, &TickReport::default(), true);
    assert_eq!(tail(&r), "wait 6000 ok 6000 1 0 - - - - -", "a good tick clears it");
    r.tick_end(8_000, &failed(), true);
    assert_eq!(tail(&r), "wait 8000 err 8000 1 0 8000 - - - -", "and the next run starts anew");
    let mut w = Report::new(REV, Role::Watchdog, 1);
    w.check_end(2, false, false, None);
    w.check_end(8, false, false, None);
    assert_eq!(w.text(), format!("v3 {} watchdog wait 8 err 8 0 0 2 - -\n", hex()));
}

/// The updater reads what the signer and the watchdog write, in every phase, and judges by the
/// same bounds the units keep.
#[tokio::test]
async fn the_updater_parses_every_report_the_units_write() {
    use sn46_signer::cycle::report::{Step, Unsent};
    use sn46_types::ids::{Block, EpochId};
    use sn46_updater::report::{
        Activity, Boundary as Named, Decided, Outcome as Word, Report as Read, Sent,
    };
    use sn46_updater::state::Unit;
    let read = |r: &Report| Read::parse(&r.text()).unwrap();
    let mut primary = Report::new(REV, Role::Primary, 10);
    let first = read(&primary);
    assert_eq!(
        (first.rev, first.unit, first.activity, first.last, first.boundary, first.restart_ok),
        (REV, Unit::Signer, Activity::Wait, None, None, false)
    );
    primary.begin(20);
    assert_eq!(read(&primary).activity, Activity::Busy);
    primary.overrun(25);
    let overran = read(&primary);
    assert_eq!((overran.last, overran.failing_since_ms), (Some((Word::Err, 25)), Some(25)));
    // A real boundary: closed and audited, the row waiting for the rate limit, then sent.
    let w = World::mem();
    let mut p = at_a_boundary(&w).await;
    primary.tick_end(30, &w.report(&mut p).await, false);
    let epoch = w.latest_epoch().await.end().get();
    let ok = Some(Word::Ok);
    let waiting = Decided::Signer { close: ok, audit: ok, send: None };
    let got = read(&primary);
    assert_eq!(got.boundary, Some(Named { epoch, decided: waiting }));
    assert_eq!((got.last, got.boundary.unwrap().verdict()), (Some((Word::Ok, 30)), None));
    w.fake.advance(6);
    primary.tick_end(40, &w.report(&mut p).await, true);
    let got = read(&primary);
    assert_eq!(got.boundary.unwrap().verdict(), Some(Word::Ok));
    assert!(got.restart_ok);
    // A row given up as unsent is read as decided, and passes nothing.
    let (config, next) = (world::common::config(), epoch + 360);
    let (start, end) = (Block::new(epoch + 1), Block::new(next));
    let later = EpochId::new(config.network, config.netuid, start, end);
    let send = Step { epoch: later, outcome: Outcome::Unsent(Unsent::TooLate) };
    let unsent = TickReport { send, ..TickReport::default() };
    primary.tick_end(50, &unsent, true);
    let got = read(&primary);
    let decided = Decided::Signer { close: None, audit: None, send: Some(Sent::Unsent) };
    assert_eq!(got.boundary, Some(Named { epoch: next, decided }));
    assert_eq!(got.boundary.unwrap().verdict(), None);
    let mut dog = Report::new([0; 20], Role::Watchdog, 1);
    dog.begin(2);
    assert_eq!((read(&dog).unit, read(&dog).activity), (Unit::Watchdog, Activity::Busy));
    dog.check_end(3, true, true, Some((7_200, true)));
    let decided = Decided::Watchdog(Word::Ok);
    assert_eq!(read(&dog).boundary, Some(Named { epoch: 7_200, decided }));
    // One set of bounds on both sides.
    use sn46_signer::health::{RECONNECT_AFTER, START_MAX, TICK, TICK_MAX, WATCH};
    assert_eq!(u128::from(sn46_updater::TICK_MAX_MS), TICK_MAX.as_millis());
    assert_eq!(u128::from(sn46_updater::START_MAX_MS), START_MAX.as_millis());
    // The updater's bound on failing rounds is made of this side's periods.
    assert_eq!(u128::from(sn46_updater::ROUND_PERIOD_MAX_MS), WATCH.max(TICK).as_millis());
    assert_eq!(sn46_updater::RECONNECT_AFTER, u64::from(RECONNECT_AFTER));
}

/// The process systemd starts after a tick overrun (exit 75) says how many of its revision went
/// that way: systemd forgets how the one before ended once the next runs, the report does not.
#[test]
fn a_process_started_after_an_overrun_takes_the_count_over() {
    use sn46_signer::health::Reporter;
    use sn46_updater::report::Report as Read;
    let dir = std::env::temp_dir().join(format!("sn46-overrun-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let read = || Read::parse(&std::fs::read_to_string(dir.join("report")).unwrap()).unwrap();
    let mut first = Reporter::open(Some(&dir), Role::Primary, 1).unwrap();
    assert_eq!(read().overruns, 0);
    first.begin(2).unwrap();
    first.overrun(3).unwrap();
    assert_eq!(read().overruns, 1);
    drop(first);
    let mut second = Reporter::open(Some(&dir), Role::Primary, 4).unwrap();
    assert_eq!((read().overruns, read().last), (1, None), "the count, and nothing else");
    second.begin(5).unwrap();
    second.overrun(6).unwrap();
    drop(second);
    drop(Reporter::open(Some(&dir), Role::Primary, 7).unwrap());
    assert_eq!(read().overruns, 2);
    std::fs::remove_dir_all(&dir).unwrap();
    // Another revision's line, another role's, or no report at all: nothing is taken over.
    let left = |rev: [u8; 20], role| {
        let mut r = Report::new(rev, role, 1);
        r.overrun(2);
        r.text()
    };
    let after = |line: &str| Report::new(REV, Role::Primary, 9).after(line).text();
    assert!(after(&left(REV, Role::Primary)).contains(" none 0 0 1 2 "), "failing since 2 too");
    for other in [left([1; 20], Role::Primary), left(REV, Role::Watchdog), "v3 junk".into()] {
        assert!(after(&other).contains(" none 0 0 0 - "), "{other}");
    }
}
