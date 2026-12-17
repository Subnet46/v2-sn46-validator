//! A close that starts from the reference validator's checkpoint: after boundaries this validator
//! missed, and after a close of its own that never stored. The claim epoch is the chain's, and
//! the idle counts are the checkpoint's, so the summary settles, and settles the same in this
//! process as after a restart.

mod world;

use sn46_epoch::source::{EpochSource, PayoutRow, StoredSummary};
use sn46_signer::Signer;
use sn46_signer::cycle::Faults;
use sn46_signer::cycle::close::close_epoch;
use sn46_signer::cycle::report::{Outcome, Wait};
use sn46_types::ids::Hotkey;
use sn46_types::units::{Owed, Units};
use world::common::{self, auditor_key, config, last_epoch, signer_key};
use world::{Ledger, Mem, World};

const REFERENCE: Hotkey = Hotkey::from_public_key([9; 32]);

/// The reference validator closes the chain's last epoch on `w`'s ledger and settles it: nothing
/// credited, every claim carried, every line idle for `idle` epochs.
async fn reference_closes(w: &World<Mem>, idle: u32) -> StoredSummary {
    let source = w.ledger.0.source(REFERENCE);
    let signer = Signer {
        source: source.clone(),
        chain: w.ours(),
        config: config(),
        key: signer_key(),
        auditor: auditor_key().public_key(),
        hotkey: REFERENCE,
    };
    let claim = last_epoch(&w.fake).await;
    let closed = close_epoch(&signer, claim, async || Ok(common::PRICE)).await.unwrap();
    let rows: Vec<PayoutRow> = closed
        .summary
        .miners
        .iter()
        .map(|line| PayoutRow {
            uid: line.uid,
            hotkey: line.hotkey,
            claim: line.claim,
            credited: Units::new(0),
            carried: line.claim,
            dust_written_off: Owed::ZERO,
            idle_epochs: Some(idle),
        })
        .collect();
    assert!(!rows.is_empty(), "a checkpoint with lines");
    source.store_payouts(closed.stored.key, &closed.stored.hash, &rows).await.unwrap();
    closed.stored
}

/// Through the rate limit to the row's send, then over the boundary that pays it.
async fn send_and_settle(w: &World<Mem>, p: &mut world::TestPrimary<Mem>) {
    for _ in 0..2 {
        w.fake.advance(6);
        w.tick(p).await.unwrap();
    }
    w.fake.advance(w.fake.blocks_to_epoch());
    let report = w.report(p).await;
    assert_eq!(report.settle.outcome, Outcome::Done, "{report:?}");
}

/// The node is out of reach over a boundary; the reference validator closes and settles the
/// epoch that ended there. Our next close starts from that checkpoint. Its claim epoch is the
/// chain's last one: stretched back to the last boundary we saw it would overlap the checkpoint,
/// be stored, and never settle.
#[tokio::test]
async fn a_close_after_a_missed_boundary_claims_the_chains_epoch_and_settles() {
    let w = World::mem();
    w.ledger.0.set_reference(REFERENCE);
    let mut p = w.primary(Faults::default());
    w.tick(&mut p).await.unwrap();
    w.ledger.settle(&[(1, 1_000)]).await;
    w.fake.advance(w.fake.blocks_to_epoch());
    w.boundary().await;
    let checkpoint = reference_closes(&w, 0).await;
    // We saw nothing of that boundary. Work goes on, and the next one comes.
    w.ledger.settle(&[(2, 500)]).await;
    w.fake.advance(w.fake.blocks_to_epoch());
    let report = w.report(&mut p).await;
    assert_eq!(report.close.outcome, Outcome::Done, "{report:?}");
    assert_eq!(report.audit.outcome, Outcome::Done, "{report:?}");
    assert_eq!(w.latest_epoch().await, last_epoch(&w.fake).await, "the chain's epoch, not ours");
    let stored = w.ledger.source().latest_summary().await.unwrap().unwrap();
    let named = stored.previous.map(|named| (named.key, named.hash));
    assert_eq!(named, Some((checkpoint.key, checkpoint.hash)), "it starts from the checkpoint");
    send_and_settle(&w, &mut p).await;
    let lines = w.ledger.source().payout_rows(stored.key).await.unwrap();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].1.claim, Owed::new(Units::new(1_500)), "the missed epoch's work too");
}

/// Our close of an epoch never stores (no watermark while it could), the reference validator's
/// does, and our next close starts from that checkpoint. The idle counts of its settlement are
/// the checkpoint's, as they are after a restart: not those of the last epoch this process
/// settled, an older one.
#[tokio::test]
async fn the_idle_counts_are_those_of_the_summary_the_close_started_from() {
    let w = World::mem();
    w.ledger.0.set_reference(REFERENCE);
    let mut p = w.primary(Faults::default());
    w.tick(&mut p).await.unwrap();
    w.ledger.settle(&[(1, 1_000)]).await;
    w.next_epoch(&mut p).await;
    // The next boundary: our first epoch is settled (by this process), and the close of the
    // epoch that just ended waits for a watermark the boundary job has not recorded.
    w.fake.advance(w.fake.blocks_to_epoch());
    let report = p.tick().await;
    assert_eq!(report.settle.outcome, Outcome::Done, "{report:?}");
    assert_eq!(report.close.outcome, Outcome::Waiting(Wait::Watermark), "{report:?}");
    assert_eq!(p.last_settlement().unwrap().lines[0].idle_epochs, 0, "it had work");
    // Recorded late; the reference validator closes that epoch, its line idle for 7 epochs.
    w.boundary().await;
    let checkpoint = reference_closes(&w, 7).await;
    // The epoch after it has no work: the line only carries its balance, an idle epoch more.
    w.fake.advance(w.fake.blocks_to_epoch());
    let report = w.report(&mut p).await;
    assert_eq!(report.close.outcome, Outcome::Done, "{report:?}");
    let stored = w.ledger.source().latest_summary().await.unwrap().unwrap();
    assert_eq!(stored.previous.map(|named| named.key), Some(checkpoint.key));
    send_and_settle(&w, &mut p).await;
    let lines = w.ledger.source().payout_rows(stored.key).await.unwrap();
    assert_eq!(lines[0].1.idle_epochs, Some(8), "the checkpoint's 7 and this one");
}
