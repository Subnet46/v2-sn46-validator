//! Mode A and a restart between the commit and its reveal. The chain does not show a commit's
//! row before the reveal, so the signer journals each commit in the ledger when it lands; its
//! successor keeps a commit the journal shows landed, and burns over anything else, as it did
//! before there was a journal.

mod world;

use sn46_chain::Committed;
use sn46_epoch::source::EpochSource;
use sn46_log::events::EpochEvent;
use sn46_signer::cycle::Faults;
use sn46_signer::cycle::recover::row_hash;
use sn46_signer::cycle::report::Outcome;
use sn46_types::epoch::ConsensusMode;
use sn46_types::ids::Uid;
use world::{Ledger, TestPrimary, World, burn_row, common};

/// What the miner is owed: enough to weigh in a row at tempo 360.
const WORK: u64 = 1_000_000;

/// The fake chain under Yuma with commit-reveal, an epoch long enough for drand's margins.
fn mode_a() -> sn46_chain::fake::FakeChain {
    let fake = common::chain(ConsensusMode::Yuma, true);
    fake.set_tempo(360);
    fake
}

/// A primary that closed an epoch with work and committed its row: the epoch's key and the
/// commit it holds.
async fn committed<L: Ledger>(w: &World<L>) -> (TestPrimary<L>, i64, Committed) {
    let mut p = w.primary(Faults::default());
    w.tick(&mut p).await.unwrap();
    w.ledger.settle(&[(1, WORK)]).await;
    w.fake.advance(w.fake.blocks_to_epoch());
    for _ in 0..8 {
        let _ = w.tick(&mut p).await;
        if let Some(sent) = p.state().sent()
            && let Some(commit) = sent.commit.clone()
        {
            let key = sent.closed.stored.key;
            assert_ne!(commit.row, burn_row(), "the plan is a real row");
            return (p, key, commit);
        }
        w.fake.advance(6);
    }
    panic!("the plan was never committed");
}

/// The successor's first ticks, then the boundary that reveals: the row that counted there.
async fn restarted<L: Ledger>(w: &World<L>) -> (TestPrimary<L>, Vec<(Uid, u16)>) {
    let mut second = w.primary(Faults::default());
    for _ in 0..3 {
        w.fake.advance(6);
        let _ = w.tick(&mut second).await;
    }
    w.fake.advance(w.fake.blocks_to_epoch());
    for _ in 0..12 {
        w.fake.advance(1);
        let _ = w.tick(&mut second).await;
    }
    let counted = w.fake.counted_row(Uid::new(1)).expect("a row counted at the boundary");
    (second, counted)
}

async fn a_landed_commit_is_kept<L: Ledger>(w: &World<L>) {
    let (first, key, commit) = committed(w).await;
    let entry = w.ledger.source().commit_at(key).await.unwrap().expect("journalled");
    assert_eq!(entry.commit_block, Some(commit.landed.block.get()), "with the block it landed in");
    assert_eq!((entry.row_hash, entry.reveal_round), (row_hash(&commit.row), commit.round));
    drop(first);
    let mut second = w.primary(Faults::default());
    w.fake.advance(6);
    let report = w.report(&mut second).await;
    assert_eq!(report.recovery.outcome, Outcome::Done, "{report:?}");
    assert_eq!(report.safety_burn.outcome, Outcome::NotDue, "no burn over the commit");
    let held = second.state().sent().expect("the row is taken up as sent");
    assert_eq!(held.commit.as_ref(), Some(&commit), "with the commit the journal holds");
    assert!(second.state().burn_owed(true).is_none());
    drop(second);
    let (second, counted) = restarted(w).await;
    assert!(counted.iter().any(|(uid, weight)| *uid == Uid::new(5) && *weight > 0), "{counted:?}");
    let settled = second.last_settlement().expect("settled at the boundary that revealed it");
    assert!(settled.lines[0].credited.get() > 0, "and the miner was paid: {settled:?}");
    assert!(w.settled(key).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn mode_a_a_restart_after_the_commit_landed_keeps_it_through_the_journal() {
    a_landed_commit_is_kept(&World::mem_on(mode_a())).await;
}

/// The same with the journal behind control's endpoint (record-commit, commit-landed, commit).
#[tokio::test(flavor = "multi_thread")]
async fn mode_a_a_restart_after_the_commit_landed_keeps_it_through_the_endpoint() {
    a_landed_commit_is_kept(&World::http_on(mode_a()).await).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn mode_a_a_restart_before_the_commit_is_marked_landed_burns() {
    let w = World::mem_on(mode_a());
    // The predecessor stops between journalling the commit and marking where it landed.
    w.refuse_landed_marks(true);
    let (first, key, _) = committed(&w).await;
    let entry = w.ledger.source().commit_at(key).await.unwrap().expect("journalled");
    assert_eq!(entry.commit_block, None, "not known to have landed");
    drop(first);
    w.refuse_landed_marks(false);
    let (second, counted) = restarted(&w).await;
    assert_eq!(counted, burn_row(), "the burn commit replaced it");
    let settled = second.last_settlement().expect("settled against the burn");
    assert_eq!(settled.lines[0].credited.get(), 0);
    assert_eq!(settled.lines[0].carried.balance_after.units().get(), WORK, "the claim is carried");
}

/// The ledger took no landed mark when the commit landed: a restart now would burn over the
/// commit, so none is welcome (the updater waits) until a later tick has journalled it. Then a
/// restart keeps the commit.
#[tokio::test(flavor = "multi_thread")]
async fn mode_a_a_commit_not_yet_journalled_holds_restarts_off_until_it_is() {
    let w = World::mem_on(mode_a());
    w.refuse_landed_marks(true);
    let (mut first, key, commit) = committed(&w).await;
    assert!(first.state().unjournalled().is_some());
    assert!(!first.state().restart_welcome(), "a start now would burn over the commit");
    w.fake.advance(1);
    let _ = w.tick(&mut first).await;
    assert!(!first.state().restart_welcome(), "still refused: still not welcome");
    w.refuse_landed_marks(false);
    w.fake.advance(1);
    let _ = w.tick(&mut first).await;
    let entry = w.ledger.source().commit_at(key).await.unwrap().expect("journalled");
    assert_eq!(entry.commit_block, Some(commit.landed.block.get()), "marked by the later tick");
    assert!(first.state().unjournalled().is_none());
    assert!(first.state().restart_welcome(), "a start finds the commit now");
    drop(first);
    let (_, counted) = restarted(&w).await;
    assert_eq!(counted, commit.row, "the real row counted");
}

/// The landed mark reached the ledger but its answer was lost (on both tries): the next tick's
/// journal write finds the commit there, landed at its block, and that is the journal done, not
/// a conflict to retry every tick until the reveal.
#[tokio::test(flavor = "multi_thread")]
async fn mode_a_a_landed_mark_whose_answer_was_lost_is_journalled_at_the_next_tick() {
    let w = World::mem_on(mode_a());
    w.refuse_landed_marks(true);
    let (mut first, key, commit) = committed(&w).await;
    assert!(first.state().unjournalled().is_some());
    let block = commit.landed.block.get();
    let marked = w.ledger.source().commit_landed(key, block).await.unwrap();
    assert_eq!(marked.and_then(|c| c.commit_block), Some(block), "the mark that took");
    w.refuse_landed_marks(false);
    w.fake.advance(1);
    let _ = w.tick(&mut first).await;
    assert!(first.state().unjournalled().is_none(), "journalled: a start finds the commit");
}

/// Codex pass 4: the commit landed but its mark did not, and the start comes at the boundary
/// that reveals it, one block before the reveal lands (the DO localnet's lag). Our last write is
/// the commit, whose block still holds the row before: not proof the row was never sent. The
/// start says nothing it cannot know (no `too_late`).
#[tokio::test(flavor = "multi_thread")]
async fn mode_a_a_commit_awaiting_its_reveal_at_a_start_is_not_called_unsent() {
    let w = World::mem_on(mode_a());
    w.fake.set_reveal_lag(1);
    w.refuse_landed_marks(true);
    let (first, key, _) = committed(&w).await;
    let entry = w.ledger.source().commit_at(key).await.unwrap().expect("journalled");
    assert_eq!(entry.commit_block, None, "its landed mark was lost");
    drop(first);
    w.refuse_landed_marks(false);
    w.fake.advance(w.fake.blocks_to_epoch());
    let mut second = w.primary(Faults::default());
    let report = w.report(&mut second).await;
    assert_eq!(report.recovery.outcome, Outcome::Done, "{report:?}");
    assert!(!matches!(report.send.outcome, Outcome::Unsent(_)), "{report:?}");
    let log = w.logged(&EpochEvent::ChainChecks { mode: "mark" }, "chain checks mode");
    assert!(!log.contains("event=SendFailed"), "{log}");
}

#[tokio::test(flavor = "multi_thread")]
async fn mode_a_a_restart_with_the_journal_unreachable_burns_as_before() {
    let w = World::mem_on(mode_a());
    let (first, key, commit) = committed(&w).await;
    let entry = w.ledger.source().commit_at(key).await.unwrap().expect("journalled");
    assert_eq!(entry.commit_block, Some(commit.landed.block.get()));
    drop(first);
    w.hide_journal(true);
    let mut second = w.primary(Faults::default());
    w.fake.advance(6);
    let report = w.report(&mut second).await;
    assert_eq!(report.recovery.outcome, Outcome::Done, "no journal is no failure: {report:?}");
    assert!(second.state().sent().is_some_and(|sent| sent.commit.is_none()));
    assert_eq!(report.safety_burn.outcome, Outcome::Done, "the burn is committed at once");
    drop(second);
    // The journal comes back after the burn went out: the commit under it is no longer our
    // last write, and a third start does not take it up.
    w.hide_journal(false);
    let mut third = w.primary(Faults::default());
    w.fake.advance(1);
    let report = w.report(&mut third).await;
    assert_eq!(report.recovery.outcome, Outcome::Done, "{report:?}");
    assert!(third.state().sent().is_some_and(|sent| sent.commit.is_none()));
    drop(third);
    let (_, counted) = restarted(&w).await;
    assert_eq!(counted, burn_row());
}
