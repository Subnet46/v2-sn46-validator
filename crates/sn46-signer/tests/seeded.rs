//! The latest summary the ledger's migration seeded unsettled (ADR 0026; the old signer settles
//! one epoch and closes the next in one tick, so it is stopped with its latest summary audited ok
//! and not settled). It has no work hash and its work is in no work set, so through control's
//! endpoint it cannot be rebuilt: the signer settles it from its stored bytes, once, with the idle
//! counts its predecessor's lines give, and only when this signer's key signed it and our auditor
//! passed it.

mod world;

use sn46_chain::fake::FakeClient;
use sn46_epoch::inputs::Work;
use sn46_epoch::key_of;
use sn46_epoch::mem::MemSource;
use sn46_epoch::source::{EpochSource, PayoutRow, StoredSummary};
use sn46_signer::cycle::Faults;
use sn46_signer::cycle::close::{Closed, close_epoch};
use sn46_signer::cycle::report::Outcome;
use sn46_signer::submit::set_and_read_back;
use sn46_signer::{Signer, SignerError};
use sn46_types::ids::{Hotkey, Uid};
use sn46_types::units::{Owed, Units};
use world::common::{self, MINER, NETUID, VALIDATOR, auditor_key, config, last_epoch, signer_key};
use world::{Http, InProcess, Ledger, World};

/// A miner that served in epoch 1 and left the subnet: in epoch 2 it only carries its balance.
const GONE: Hotkey = Hotkey::from_public_key([8; 32]);

/// The signer of before closes the epoch that ends at the next boundary, on a watermark recorded
/// without a work set.
async fn close_legacy(w: &World<Http>, before: &Signer<FakeClient, MemSource>) -> Closed {
    let fake = &w.fake;
    fake.advance(fake.blocks_to_epoch());
    let claim = last_epoch(fake).await;
    let recorded = w.memory().record_legacy_watermark(key_of(&claim).unwrap()).unwrap();
    assert!(!recorded.work_recorded, "from before work sets");
    let closed = close_epoch(before, claim, async || Ok(common::PRICE)).await.unwrap();
    assert_eq!(closed.summary.work, None);
    closed
}

/// What the signer of before left: epoch 1 settled with every claim carried and no idle count
/// (it kept them in memory), epoch 2 closed over no new work, its row set, its payout lines not
/// written; audited ok when `audited`. Both summaries are signed with `key`. Returns epoch 2's.
async fn left_by_the_signer_of_before(
    w: &World<Http>,
    key: sn46_hop::crypto::SigningKey,
    audited: bool,
) -> StoredSummary {
    let fake = &w.fake;
    let before = Signer {
        source: w.ledger.direct(),
        chain: w.ours(),
        config: config(),
        key,
        auditor: auditor_key().public_key(),
        hotkey: Hotkey::from_public_key(VALIDATOR),
    };
    w.ledger.settle(&[(1, 1_000)]).await;
    w.memory().settle(Work { hotkey: GONE, uid: Uid::new(6), ..world::work(300) });
    let first = close_legacy(w, &before).await;
    let rows: Vec<PayoutRow> = first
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
            idle_epochs: None,
        })
        .collect();
    let direct = w.ledger.direct();
    direct.store_payouts(first.stored.key, &first.stored.hash, &rows).await.unwrap();
    w.ledger.settle(&[(2, 200)]).await;
    let second = &close_legacy(w, &before).await;
    let owed: Vec<_> = second.summary.miners.iter().map(|line| (line.hotkey, line.owed)).collect();
    let units = |n| Owed::new(Units::new(n));
    assert_eq!(owed, [(Hotkey::from_public_key(MINER), units(200)), (GONE, units(0))]);
    if audited {
        let auditor = InProcess {
            source: w.ledger.direct(),
            chain: w.ours(),
            config: config(),
            tao_usd_cents: Some(common::TAO_CENTS),
        };
        use sn46_signer::cycle::audit::Auditor;
        auditor.audit(second.stored.key, false).await.unwrap();
    }
    fake.advance(6);
    set_and_read_back(&w.ours(), NETUID, Uid::new(1), &second.row, false).await.unwrap();
    second.stored.clone()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_audited_legacy_summary_is_settled_from_its_bytes() {
    let w = World::http().await;
    let fake = &w.fake;
    let seeded = left_by_the_signer_of_before(&w, signer_key(), true).await;
    let row = w.our_row().await;
    assert!(w.pays_the_miner().await, "{row:?}");
    // The endpoint signer starts: the summary is taken up as sent, its row stays.
    let mut p = w.primary(Faults::default());
    let report = w.report(&mut p).await;
    assert_eq!(report.recovery.outcome, Outcome::Done, "{report:?}");
    fake.advance(6);
    w.tick(&mut p).await.unwrap();
    assert_eq!(w.our_row().await, row, "the row of before stands");
    // The boundary that pays it: settled from its bytes, with the idle count its predecessor's
    // lines give (none stored: from zero), and once.
    fake.advance(fake.blocks_to_epoch());
    let report = w.report(&mut p).await;
    assert_eq!(report.settle.outcome, Outcome::Done, "{report:?}");
    let source = w.ledger.direct();
    let lines = source.payout_rows(seeded.key).await.unwrap();
    assert!(lines.iter().all(|(hash, _)| *hash == seeded.hash));
    let idle: Vec<_> = lines.iter().map(|(_, line)| (line.hotkey, line.idle_epochs)).collect();
    // Its predecessor's lines store no count (the signer of before kept them in memory): the
    // counts start from zero. The miner worked in the epoch; the one that left is idle one.
    assert_eq!(idle, [(Hotkey::from_public_key(MINER), Some(0)), (GONE, Some(1))]);
    let paid = lines.iter().find(|(_, line)| line.hotkey == Hotkey::from_public_key(MINER));
    let line = paid.unwrap().1;
    assert_eq!(line.claim, Owed::new(Units::new(1_200)));
    assert!(line.credited.get() > 0, "the row of before paid the miner: {line:?}");
    assert_eq!(source.summary_at(seeded.key).await.unwrap(), Some(seeded.clone()), "untouched");
    for step in [6, 6, fake.blocks_to_epoch(), 6] {
        fake.advance(step);
        let report = w.report(&mut p).await;
        assert!(report.failures().next().is_none(), "{report:?}");
    }
    assert_eq!(source.payout_rows(seeded.key).await.unwrap(), lines, "settled once");
    let next = source.latest_summary().await.unwrap().unwrap();
    assert!(next.key > seeded.key, "closes go on after it");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_seeded_summary_is_settled_only_when_ours_and_audited() {
    // Signed with another key than this signer's.
    let w = World::http().await;
    let seeded = left_by_the_signer_of_before(&w, auditor_key(), true).await;
    let mut p = w.primary(Faults::default());
    let report = w.report(&mut p).await;
    let failure = report.recovery.outcome.failure().map(|f| f.error.clone());
    assert_eq!(failure, Some(SignerError::SeededSummaryNotOurs), "{report:?}");
    assert!(w.ledger.direct().payout_rows(seeded.key).await.unwrap().is_empty());
    // Ours, and no verdict of our auditor on it.
    let w = World::http().await;
    let seeded = left_by_the_signer_of_before(&w, signer_key(), false).await;
    let mut p = w.primary(Faults::default());
    let report = w.report(&mut p).await;
    let failure = report.recovery.outcome.failure().map(|f| f.error.clone());
    let refused = SignerError::AuditRefused("no verdict is stored".into());
    assert_eq!(failure, Some(refused), "{report:?}");
    assert!(w.ledger.direct().payout_rows(seeded.key).await.unwrap().is_empty());
}
