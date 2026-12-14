//! The signer on control's ledger endpoint (ADR 0026) where the endpoint itself matters: control
//! out of reach at a boundary, over one boundary and over two, and what a validator's two keys
//! may write. The whole cycle through the endpoint is `cycle.rs`'s `endpoint::*`.

mod world;

use sn46_chain::ChainClient;
use sn46_epoch::EpochError;
use sn46_epoch::source::EpochSource;
use sn46_log::events::EpochEvent;
use sn46_signer::cycle::Faults;
use sn46_signer::cycle::report::{Operation, Outcome, Wait, Why};
use sn46_types::epoch::EpochSummary;
use sn46_types::ids::Uid;
use world::common::NETUID;
use world::{Http, Ledger, World, burn_row};

/// The key of the epoch that last ended on the chain.
async fn ended(w: &World<Http>) -> i64 {
    i64::try_from(w.ours().subnet(NETUID).await.unwrap().last_epoch_block.get()).unwrap()
}

/// Control is away for `boundaries` epoch boundaries, with work settled in each epoch. Every
/// close waits (no failure, no chain outage), the burn row stands, and when control is back and
/// its boundary job has recorded the missed watermarks, oldest first, one close covers them all.
async fn control_away_over(boundaries: usize) {
    let w = World::http().await;
    let fake = &w.fake;
    let mut p = w.primary(Faults::default());
    w.tick(&mut p).await.unwrap();
    w.ledger.settle(&[(1, 1_000)]).await;
    w.next_epoch(&mut p).await;
    fake.advance(fake.blocks_to_epoch());
    w.tick(&mut p).await.unwrap(); // the first epoch is paid and settled
    let direct = w.ledger.direct();
    let closed_before = direct.latest_summary().await.unwrap().unwrap().key;
    let url = w.ledger.control.url();

    w.ledger.control.stop();
    let mut missed = Vec::new();
    for n in 0..boundaries {
        w.ledger.settle(&[(10 + n as u128, 700)]).await;
        fake.advance(fake.blocks_to_epoch());
        missed.push(ended(&w).await);
        // No boundary job: it is control's.
        let report = p.tick().await;
        assert_eq!(report.close.outcome, Outcome::Waiting(Wait::LedgerEndpoint), "{report:?}");
        // The row of the epoch before cannot be settled either: that one failure is the
        // settlement's own, and it names the endpoint.
        for (operation, _, failure) in report.failures() {
            assert_eq!((operation, failure.why()), (Operation::Settle, Why::Ledger), "{report:?}");
            assert!(failure.error.to_string().contains(&url), "{failure:?}");
        }
        assert!(!report.is_outage(), "no outage of the chain: nothing to reconnect");
        let waits = report
            .events()
            .into_iter()
            .any(|event| matches!(event, EpochEvent::CloseWaiting { why: "ledger_endpoint", .. }));
        assert!(waits, "the log names the endpoint as what the close waits for");
        fake.advance(6);
        let again = p.tick().await;
        assert_eq!(again.close.outcome, Outcome::Waiting(Wait::LedgerEndpoint), "{again:?}");
        assert_eq!(w.our_row().await, burn_row(), "the burn row stands meanwhile");
    }
    let latest = direct.latest_summary().await.unwrap().unwrap().key;
    assert_eq!(latest, closed_before, "nothing was closed");

    w.ledger.control.restart().await;
    for key in &missed {
        w.ledger.boundary(*key).await;
    }
    let report = p.tick().await;
    assert_eq!((&report.close.outcome, &report.audit.outcome), (&Outcome::Done, &Outcome::Done));
    let source = w.ledger.source();
    let latest = source.latest_summary().await.unwrap().unwrap();
    assert_eq!(Some(latest.key), missed.last().copied(), "the epoch that ended last is closed");
    assert_eq!(latest.previous.map(|named| named.key), Some(closed_before));
    let summary = EpochSummary::parse(&latest.bytes).unwrap();
    let requests: u64 = summary.miners[0].models.iter().map(|line| u64::from(line.requests)).sum();
    assert_eq!(requests, boundaries as u64, "every epoch's work of the outage is in it");
    for key in &missed[..missed.len() - 1] {
        assert_eq!(source.summary_at(*key).await, Ok(None), "no summary of an epoch in between");
    }
    fake.advance(6);
    p.tick().await;
    fake.advance(6);
    p.tick().await;
    assert!(w.pays_the_miner().await, "and its row goes out");
}

#[tokio::test(flavor = "multi_thread")]
async fn control_down_at_a_boundary_waits_with_the_burn_row_and_the_next_close_covers_it() {
    control_away_over(1).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn control_down_over_two_boundaries_is_covered_by_one_close() {
    control_away_over(2).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signer_started_while_control_is_down_burns_and_closes_the_backlog_when_it_is_back() {
    let w = World::http().await;
    let fake = &w.fake;
    let mut first = w.primary(Faults::default());
    w.tick(&mut first).await.unwrap();
    w.ledger.settle(&[(1, 1_000)]).await;
    w.next_epoch(&mut first).await;
    fake.advance(fake.blocks_to_epoch());
    w.tick(&mut first).await.unwrap();
    let direct = w.ledger.direct();
    let closed_before = direct.latest_summary().await.unwrap().unwrap().key;
    w.ledger.control.stop();
    w.ledger.settle(&[(2, 700)]).await;
    fake.advance(fake.blocks_to_epoch());
    let missed = ended(&w).await;
    first.tick().await;
    drop(first);
    // A cold start with control away: what the predecessor left cannot be read, the burn row
    // goes at once, and the recovery is tried again every tick.
    let mut second = w.primary(Faults::default());
    fake.advance(6);
    let report = second.tick().await;
    let failure = report.recovery.outcome.failure().expect("the recovery read the ledger");
    assert_eq!(failure.why(), Why::Ledger);
    assert!(failure.error.to_string().contains(&w.ledger.control.url()), "{failure:?}");
    assert_eq!(w.our_row().await, burn_row());
    w.ledger.control.restart().await;
    w.ledger.boundary(missed).await;
    fake.advance(6);
    let report = second.tick().await;
    assert_eq!(report.recovery.outcome, Outcome::Done, "{report:?}");
    // It saw no boundary itself: the missed epoch's work is claimed by the next close.
    w.ledger.settle(&[(3, 700)]).await;
    fake.advance(fake.blocks_to_epoch());
    let report = w.report(&mut second).await;
    assert_eq!(report.close.outcome, Outcome::Done, "{report:?}");
    let latest = direct.latest_summary().await.unwrap().unwrap();
    assert_eq!(latest.previous.map(|named| named.key), Some(closed_before));
    let summary = EpochSummary::parse(&latest.bytes).unwrap();
    let requests: u64 = summary.miners[0].models.iter().map(|line| u64::from(line.requests)).sum();
    assert_eq!(requests, 2, "the work of the outage and of the epoch after it");
    assert_eq!(direct.summary_at(missed).await, Ok(None));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_signers_key_writes_the_close_and_the_auditors_only_its_verdict() {
    let w = World::http().await;
    let mut p = w.primary(Faults::default());
    w.tick(&mut p).await.unwrap();
    w.ledger.settle(&[(1, 1_000)]).await;
    w.next_epoch(&mut p).await;
    w.fake.advance(w.fake.blocks_to_epoch());
    w.tick(&mut p).await.unwrap();
    let (signer, auditor) = (w.ledger.source(), w.ledger.auditor_source());
    let key = ended(&w).await - 40;
    let stored = signer.summary_at(key).await.unwrap().expect("the first close");
    let lines = signer.payout_rows(key).await.unwrap();
    assert_eq!(lines.len(), 1, "settled through the endpoint");
    let verdict = signer.verdict(key, &stored.hash).await.unwrap().expect("audited");
    assert!(verdict.ok);
    // Both keys read the same; a repeated write answers with what is stored.
    assert_eq!(auditor.summary_at(key).await, Ok(Some(stored.clone())));
    assert_eq!(signer.store_summary(&stored).await, Ok(stored.clone()));
    let rows: Vec<_> = lines.iter().map(|(_, row)| *row).collect();
    assert_eq!(signer.store_payouts(key, &stored.hash, &rows).await, Ok(lines.clone()));
    // Other lines for a settled epoch are the ledger's refusal, carried back as the source's.
    let mut others = rows.clone();
    others[0].uid = Uid::new(6);
    let conflict = Err(EpochError::OtherPayouts);
    assert_eq!(signer.store_payouts(key, &stored.hash, &others).await, conflict);
    // The auditor's key writes no summary and no payout line; the signer's no verdict.
    assert!(matches!(auditor.store_summary(&stored).await, Err(EpochError::Range(_))));
    let refused = auditor.store_payouts(key, &stored.hash, &rows).await;
    assert!(matches!(refused, Err(EpochError::Range(_))));
    assert!(matches!(signer.insert_verdict(&verdict, 1).await, Err(EpochError::Range(_))));
    // The close after it starts from this one, on our own chain.
    let next = signer.latest_summary().await.unwrap().unwrap();
    assert_eq!(next.previous.map(|named| (named.key, named.hash)), Some((key, stored.hash)));
    let start = signer.start(next.key).await.unwrap().unwrap();
    assert_eq!((start.summary, start.payouts), (stored, lines));
}

/// Control stores a summary only of an epoch it recorded, up to the watermark it recorded
/// (`NotTheStart` otherwise). The signer's close is then a named failure, nothing is stored and
/// nothing audited or planned, and the close is made again at the next tick.
#[tokio::test(flavor = "multi_thread")]
async fn a_summary_control_refuses_is_a_failed_close_and_never_a_stored_one() {
    use sn46_endpoint::{HttpSource, KeyRole};
    use sn46_epoch::feed::wire::Refusal;
    use world::server::{Fault, Server};
    let w = World::http().await;
    let mut p = w.primary(Faults::default());
    w.tick(&mut p).await.unwrap();
    w.ledger.settle(&[(1, 1_000)]).await;
    w.fake.advance(w.fake.blocks_to_epoch());
    let key = ended(&w).await;
    w.ledger.control.fault(Fault::RefuseSummary(Refusal::NotTheStart));
    let report = w.report(&mut p).await;
    let Outcome::Failed(failure) = &report.close.outcome else { panic!("{report:?}") };
    assert_eq!(failure.why(), Why::LedgerData, "{failure:?}");
    assert_eq!(report.audit.outcome, Outcome::NotDue, "nothing to audit: {report:?}");
    assert_eq!(w.ledger.direct().summary_at(key).await, Ok(None));
    assert_eq!(w.our_row().await, burn_row(), "the burn row stands");
    // The epoch's work set is still being built, or a lock was waited for too long: control
    // says to ask again, and the close waits like one whose ledger is out of reach.
    w.ledger.control.fault(Fault::RefuseSummary(Refusal::Unavailable));
    w.fake.advance(6);
    let report = w.report(&mut p).await;
    assert_eq!(report.close.outcome, Outcome::Waiting(Wait::LedgerEndpoint), "{report:?}");
    assert_eq!(w.ledger.direct().summary_at(key).await, Ok(None));
    // Each try reads the start again and builds the summary anew: never the same bytes sent
    // again after a start that moved.
    w.ledger.control.fault(Fault::None);
    w.fake.advance(6);
    let report = w.report(&mut p).await;
    assert_eq!(report.close.outcome, Outcome::Done, "{report:?}");
    let stored = w.ledger.direct().summary_at(key).await.unwrap().expect("closed now");

    // The rule itself, on a control that recorded nothing of this epoch, then another watermark.
    let other = Server::start(sn46_epoch::mem::MemLedger::default()).await;
    let validator = sn46_types::ids::Hotkey::from_public_key(world::common::VALIDATOR);
    let (signer, auditor) = (world::common::signer_key(), world::common::auditor_key());
    other.bound(validator, signer.public_key(), auditor.public_key());
    let source = HttpSource::new(&other.url(), validator, KeyRole::Signer, signer).unwrap();
    assert_eq!(source.store_summary(&stored).await, Err(EpochError::NotTheStart), "no watermark");
    other.boundary(key);
    assert_eq!(source.watermark_at(key).await.unwrap().map(|mark| mark.to_seq), Some(0));
    assert_eq!(source.store_summary(&stored).await, Err(EpochError::NotTheStart), "another one");
    assert_eq!(source.summary_at(key).await, Ok(None));
}

/// A verdict's write is answered with the one that stands, which a later audit may have signed:
/// the auditor goes by the answer. Its own outcome counts only while the answer says the same.
#[tokio::test(flavor = "multi_thread")]
async fn the_auditor_goes_by_the_verdict_control_answers_with() {
    use sn46_audit::{AuditError, Subject, record_verdict, standing};
    let w = World::http().await;
    let mut p = w.primary(Faults::default());
    w.tick(&mut p).await.unwrap();
    w.ledger.settle(&[(1, 1_000)]).await;
    w.fake.advance(w.fake.blocks_to_epoch());
    w.tick(&mut p).await.unwrap();
    let key = ended(&w).await;
    let hash = w.ledger.direct().summary_at(key).await.unwrap().unwrap().hash;
    let (source, auditor) = (w.ledger.auditor_source(), world::common::auditor_key());
    let subject = || Subject { key, hash };
    let direct = w.ledger.direct();
    let ok = sn46_audit::Outcome::Ok { lines: 1 };
    let fail = sn46_audit::Outcome::Fail { why: "forced", detail: "forced".into() };
    // Past the audit the close ran. The answer is ours: the outcome stands.
    let at = 1_000_000;
    let ours = record_verdict(&source, &auditor, subject(), &ok, at).await.unwrap();
    assert!(ours.ok);
    assert_eq!(standing(ok.clone(), &ours), Ok(ok.clone()));
    // An audit signed later already refused the summary: our ok is answered with its refusal.
    let later = record_verdict(&direct, &auditor, subject(), &fail, at + 20);
    assert!(!later.await.unwrap().ok);
    let answer = record_verdict(&source, &auditor, subject(), &ok, at + 10).await.unwrap();
    assert!(!answer.ok, "what stands, not what was sent");
    assert_eq!(standing(ok.clone(), &answer), Err(AuditError::Superseded { ok: false }));
    assert_eq!(standing(fail.clone(), &answer), Ok(fail.clone()));
    // And the other way round: a refusal sent after a later ok is no refusal in the ledger.
    let later = record_verdict(&direct, &auditor, subject(), &ok, at + 40);
    assert!(later.await.unwrap().ok);
    let answer = record_verdict(&source, &auditor, subject(), &fail, at + 30).await.unwrap();
    assert_eq!(standing(fail, &answer), Err(AuditError::Superseded { ok: true }));
}

#[test]
fn the_example_files_name_the_ledger_endpoint_and_no_database() {
    use sn46_endpoint::{HttpSource, KeyRole};
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy");
    for (name, role) in [("signer", KeyRole::Signer), ("audit", KeyRole::Auditor)] {
        let text = std::fs::read_to_string(format!("{dir}/{name}.example.toml")).unwrap();
        let deploy = sn46_epoch::deploy::Deployment::parse(&text).unwrap();
        let key = world::common::signer_key();
        let validator = sn46_types::ids::Hotkey::from_public_key(world::common::VALIDATOR);
        assert_eq!(deploy.ledger_url, "https://control.instantnetwork.ai");
        HttpSource::new(&deploy.ledger_url, validator, role, key).unwrap();
        assert!(!text.contains("postgres") && !text.contains("password"), "{name}");
    }
}
