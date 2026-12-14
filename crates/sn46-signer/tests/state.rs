//! The cycle's state (`sn46_signer::cycle::state`): the combinations it holds and the moves it
//! refuses. The closes are real ones, made on the ledger in memory.

mod world;

use sn46_chain::{Committed, Landed};
use sn46_signer::cycle::close::{Closed, close_epoch};
use sn46_signer::cycle::state::{
    Audit, BurnWay, Illegal, PendingClose, Planned, Recovery, Seen, State,
};
use sn46_types::ids::Block;
use world::common::{self, config, last_epoch};
use world::{Ledger, World};

/// The close of the epoch `epochs` boundaries after the fake chain's start, with one miner line
/// or with none.
async fn closed(epochs: u32, lines: bool) -> Closed {
    let w = World::mem();
    for _ in 0..epochs {
        w.fake.advance(w.fake.blocks_to_epoch());
    }
    if lines {
        w.ledger.settle(&[(1, 1_000)]).await;
    }
    w.boundary().await;
    let closed =
        close_epoch(&w.signer(config()), last_epoch(&w.fake).await, async || Ok(common::PRICE))
            .await
            .unwrap();
    assert_eq!(closed.summary.miners.is_empty(), !lines);
    closed
}

fn end(closed: &Closed) -> Block {
    closed.summary.claim_epoch.end()
}

fn planned(closed: Closed) -> Planned {
    Planned { closed, audit: Audit::Passed }
}

fn recovered() -> State {
    let mut state = State::new();
    state.recovered(false);
    state
}

fn commit() -> Committed {
    Committed {
        landed: Landed { block: Block::new(1_050) },
        round: 7,
        boundary: Block::new(1_080),
        row: Vec::new(),
    }
}

#[test]
fn a_start_owes_the_recovery_and_holds_nothing() {
    let state = State::new();
    assert_eq!(state.recovery(), Recovery::Owed);
    assert!(state.idle() && state.boundary().is_none() && state.pending_close().is_none());
    assert_eq!(state.burn_owed(false), None);
    assert_eq!(state.see(Block::new(1_000)), Err(Illegal::NotRecovered));
}

#[test]
fn an_owed_burn_is_written_the_way_the_chain_takes_it_now() {
    let mut state = State::new();
    assert_eq!((state.burn_owed(false), state.burn_owed(true)), (None, None));
    state.owe_burn();
    assert_eq!(state.burn_owed(false), Some(BurnWay::Set), "commit-reveal now off: set");
    assert_eq!(state.burn_owed(true), Some(BurnWay::Commit), "commit-reveal now on: committed");
    state.burn_written();
    assert_eq!(state.burn_owed(true), None);
    // The recovery says whether it is owed: not when the predecessor's row stands.
    state.owe_burn();
    state.recovered(false);
    assert_eq!(state.burn_owed(false), None);
}

#[tokio::test]
async fn a_failed_recovery_may_leave_a_sent_row_and_an_owed_burn() {
    let mut state = State::new();
    state.adopt(closed(1, true).await).unwrap();
    state.owe_burn();
    assert_eq!(state.recovery(), Recovery::Owed);
    assert!(state.sent().is_some() && state.burn_owed(false).is_some());
    // The next try takes nothing up over it.
    assert_eq!(state.adopt(closed(1, true).await), Err(Illegal::NotIdle));
}

#[test]
fn the_cursor_moves_forward_only_and_a_crossing_owes_the_close() {
    let mut state = recovered();
    assert_eq!(state.see(Block::new(1_040)), Ok(Seen::First));
    state.cross(Block::new(1_040)).unwrap();
    assert_eq!(state.pending_close(), None, "nothing ended while we watched");
    assert_eq!(state.see(Block::new(1_040)), Ok(Seen::Same));
    state.cross(Block::new(1_040)).unwrap();
    assert_eq!(state.pending_close(), None);
    let (from, to) = (Block::new(1_040), Block::new(1_080));
    assert_eq!(state.see(to), Ok(Seen::Crossed { from, to }));
    assert_eq!(state.boundary(), Some(from), "seeing does not move the cursor");
    state.cross(to).unwrap();
    assert_eq!(state.pending_close(), Some(PendingClose { to, tried: false }));
    assert_eq!(state.cross(from), Err(Illegal::BoundaryBehind));
    assert_eq!(state.boundary(), Some(to));
}

#[test]
fn a_failed_close_owes_the_burn_once_and_stays_owed_until_it_is_stored() {
    let mut state = recovered();
    state.cross(Block::new(1_040)).unwrap();
    state.cross(Block::new(1_080)).unwrap();
    assert!(state.close_failed(), "the first failure");
    assert!(state.burn_owed(false).is_some(), "fail closed");
    assert!(state.pending_close().is_some_and(|c| c.tried));
    state.burn_written();
    assert!(!state.close_failed(), "a retry that failed again");
    assert_eq!(state.burn_owed(false), None, "the burn is owed once per close");
    state.close_done();
    assert_eq!(state.pending_close(), None);
    assert!(!state.close_failed(), "no close is owed");
}

#[tokio::test]
async fn a_close_that_failed_after_storing_is_not_owed_again() {
    // Its summary was taken up as sent: the close of that epoch is done with.
    let stored = closed(2, true).await;
    let mut state = recovered();
    state.cross(Block::new(end(&stored).get() - 40)).unwrap();
    state.cross(end(&stored)).unwrap();
    state.adopt(stored).unwrap();
    assert!(state.close_failed());
    assert_eq!(state.pending_close(), None);
    // Planned (its audit failed): the same.
    let audited = closed(2, true).await;
    let mut state = recovered();
    state.cross(Block::new(end(&audited).get() - 40)).unwrap();
    state.cross(end(&audited)).unwrap();
    state.plan(Planned { closed: audited, audit: Audit::NotPassed }).unwrap();
    assert!(state.close_failed());
    assert_eq!(state.pending_close(), None);
    assert!(state.planned().is_some() && state.burn_owed(true).is_some());
}

#[tokio::test]
async fn a_plan_whose_sends_failed_stays_planned_beside_the_row_before_it() {
    let (earlier, later) = (closed(1, true).await, closed(2, true).await);
    let later_end = end(&later);
    let mut state = recovered();
    state.adopt(earlier).unwrap();
    state.plan(planned(later)).unwrap();
    // A boundary passes: the plan cannot become the sent row while the earlier one waits.
    state.park();
    assert!(state.sent().is_some() && state.planned().is_some());
    assert_eq!(state.take_plan().unwrap_err(), Illegal::WouldDropClaims);
    assert!(state.planned().is_some(), "a refused send keeps the plan");
    // Burn owed beside both.
    state.owe_burn();
    assert!(state.burn_owed(false).is_some());
    state.settled();
    state.park();
    assert!(state.planned().is_none());
    assert_eq!(state.sent().map(|s| end(&s.closed)), Some(later_end));
    assert!(state.sent().is_some_and(|s| s.commit.is_none()), "parked: never sent");
}

#[tokio::test]
async fn a_plan_replaces_only_a_plan_with_no_lines_and_is_later_than_what_is_held() {
    let mut state = recovered();
    state.plan(planned(closed(1, false).await)).unwrap();
    state.plan(planned(closed(2, true).await)).unwrap();
    assert_eq!(state.plan(planned(closed(3, true).await)), Err(Illegal::WouldDropClaims));
    let mut state = recovered();
    state.adopt(closed(2, true).await).unwrap();
    assert_eq!(state.plan(planned(closed(2, true).await)), Err(Illegal::NotLater));
    assert_eq!(state.plan(planned(closed(1, true).await)), Err(Illegal::NotLater));
    assert!(state.planned().is_none());
}

#[tokio::test]
async fn a_plan_is_taken_out_to_be_sent_and_kept_or_marked_sent() {
    let mut state = recovered();
    assert!(state.take_plan().unwrap().is_none());
    state.plan(planned(closed(1, true).await)).unwrap();
    let taken = state.take_plan().unwrap().unwrap();
    assert!(state.idle());
    state.keep_plan(taken);
    let taken = state.take_plan().unwrap().unwrap();
    state.mark_sent(taken, Some(commit()));
    assert!(state.planned().is_none());
    assert_eq!(state.sent().and_then(|s| s.commit.clone()), Some(commit()));
    // A read-back that did not match: the burn is owed while the row counts as sent.
    state.owe_burn();
    assert!(state.sent().is_some() && state.burn_owed(false).is_some());
    state.settled();
    assert!(state.idle());
}

#[tokio::test]
async fn only_an_uncommitted_sent_row_is_planned_again_and_its_audit_may_wait() {
    let mut state = State::new();
    assert_eq!(state.replan(Audit::Deferred), Err(Illegal::NothingToReplan));
    state.adopt(closed(1, true).await).unwrap();
    state.replan(Audit::Deferred).unwrap();
    assert!(state.sent().is_none());
    assert_eq!(state.planned().map(|p| p.audit), Some(Audit::Deferred));
    state.audited(true);
    assert_eq!(state.planned().map(|p| p.audit), Some(Audit::Passed));
    assert_eq!(state.replan(Audit::Passed), Err(Illegal::NothingToReplan));
    // A committed row is waited for, never planned again.
    let mut state = recovered();
    state.plan(planned(closed(1, true).await)).unwrap();
    let taken = state.take_plan().unwrap().unwrap();
    state.mark_sent(taken, Some(commit()));
    assert_eq!(state.replan(Audit::Passed), Err(Illegal::NothingToReplan));
    assert!(state.sent().is_some());
}

#[tokio::test]
async fn a_journalled_commit_goes_only_on_the_uncommitted_row_taken_up_at_a_start() {
    let refused = Err(Illegal::NoRowForCommit);
    let mut state = State::new();
    assert_eq!(state.adopt_commit(commit()), refused, "no row is held");
    state.adopt(closed(1, true).await).unwrap();
    assert_eq!(state.adopt_commit(commit()), Ok(()));
    assert_eq!(state.sent().and_then(|sent| sent.commit.clone()), Some(commit()));
    assert_eq!(state.adopt_commit(commit()), refused, "the row has its commit");
    // With its commit the row is not planned again, and once recovered no commit is taken up.
    assert_eq!(state.replan(Audit::Passed).unwrap_err(), Illegal::NothingToReplan);
    let mut state = State::new();
    state.adopt(closed(1, true).await).unwrap();
    state.recovered(true);
    assert_eq!(state.adopt_commit(commit()), refused, "the recovery is done");
}
