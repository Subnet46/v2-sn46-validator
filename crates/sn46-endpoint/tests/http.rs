//! `HttpSource` against control's side of the wire in process (`server`), over the memory ledger.
//! The cases of the source contract that need no close (`v2-sn46-epoch` `tests/sources.rs`:
//! watermarks, work, rate cards, the commit journal) run here over HTTP as they run on memory
//! and Postgres; those that close an epoch run in the signer's `tests/endpoint.rs`. Then what
//! only an endpoint has: retries, bounds, outages, the binding and the two keys.
#![allow(clippy::unwrap_used, clippy::disallowed_macros, clippy::arithmetic_side_effects)]
#![allow(clippy::indexing_slicing, clippy::cast_possible_truncation, clippy::panic)]

mod server;

use std::time::Duration;

use server::{Fault, Server};
use sn46_endpoint::{EndpointError, HttpSource, KeyRole, Limits, Outage};
use sn46_epoch::EpochError;
use sn46_epoch::feed::wire::{self, Answer, Refusal, Request, WORK_BYTES_MAX};
use sn46_epoch::inputs::Work;
use sn46_epoch::mem::MemLedger;
use sn46_epoch::source::{Commit, EpochSource, RATE_CARDS_CITED_MAX, Verdict, Watermark};
use sn46_hop::crypto::SigningKey;
use sn46_types::ids::{Hotkey, Model, Provider, RateVersion, Uid};
use sn46_types::routing::SpeedStep;
use sn46_types::units::{Owed, TokenCounts, Tokens, Units};

const VALIDATOR: Hotkey = Hotkey::from_public_key([2; 32]);
const OTHER: Hotkey = Hotkey::from_public_key([3; 32]);

fn signer_key() -> SigningKey {
    SigningKey::from_seed(&[42; 32]).unwrap()
}

fn auditor_key() -> SigningKey {
    SigningKey::from_seed(&[43; 32]).unwrap()
}

/// Calls that fail fast: a stalled control costs a test a fraction of a second.
const QUICK: Limits = Limits {
    small: Duration::from_millis(300),
    large: Duration::from_millis(300),
    attempts: 2,
    pause: Duration::from_millis(10),
};

/// A control over an empty ledger with both validators' keys bound.
async fn control() -> (MemLedger, Server) {
    let ledger = MemLedger::default();
    let server = Server::start(ledger.clone()).await;
    for hotkey in [VALIDATOR, OTHER] {
        server.bound(hotkey, signer_key().public_key(), auditor_key().public_key());
    }
    (ledger, server)
}

fn source(server: &Server, validator: Hotkey, role: KeyRole) -> HttpSource {
    let key = if role == KeyRole::Signer { signer_key() } else { auditor_key() };
    HttpSource::new(&server.url(), validator, role, key).unwrap().with_limits(QUICK)
}

fn signer(server: &Server) -> HttpSource {
    source(server, VALIDATOR, KeyRole::Signer)
}

fn work(n: u64) -> Work {
    Work {
        hotkey: Hotkey::from_public_key([7; 32]),
        uid: Uid::new(5),
        model: Model::DeepSeekV41Flash,
        rate: RateVersion::new(1),
        tokens: Tokens::new(TokenCounts { prompt: n, cached: 0, completion: 0, reasoning: 0 })
            .unwrap(),
        owed: Owed::new(Units::new(n)),
        provider: Provider::DeepInfra,
        speed: None,
        pays: true,
        expected_cached: 0,
    }
}

fn card(version: u32) -> String {
    format!(
        "version = {version}\nmodel = \"deepseek-ai/DeepSeek-V4.1-Flash-1017\"\n\
         price = {{ prompt = 3300, cached = 66, completion = 13200 }}\n\
         payout = {{ prompt = {version}, cached = 0, completion = 0 }}\n"
    )
}

#[tokio::test]
async fn a_watermark_is_recorded_once_and_is_the_same_for_every_validator() {
    let (ledger, server) = control().await;
    let source = signer(&server);
    assert_eq!(source.watermark_at(40).await, Ok(None), "a close waits for it");
    ledger.settle(work(10));
    ledger.settle(work(10));
    server.boundary(40);
    let first = Watermark { to_seq: 2, work_recorded: true };
    ledger.settle(work(10));
    server.boundary(40);
    assert_eq!(source.watermark_at(40).await, Ok(Some(first)), "the first one stands");
    server.boundary(80);
    let later = Watermark { to_seq: 3, work_recorded: true };
    let theirs = self::source(&server, OTHER, KeyRole::Auditor);
    assert_eq!(theirs.watermark_at(80).await, Ok(Some(later)));
    assert_eq!(source.watermark_at(60).await, Ok(None));
}

#[tokio::test]
async fn a_watermark_without_its_work_set_waits_while_no_summary_is_stored() {
    let (ledger, server) = control().await;
    ledger.settle(work(10));
    server.legacy_boundary(40);
    let recorded = Request::Watermark { key: 40 };
    let on_the_wire = signer(&server).ask(&recorded).await.unwrap();
    assert_eq!(on_the_wire, Answer::Watermark(Some(Watermark { to_seq: 1, work_recorded: false })));
    // Its work is in no work set: nothing to close over through the endpoint yet.
    assert_eq!(signer(&server).watermark_at(40).await, Ok(None));
}

#[tokio::test]
async fn work_is_read_between_watermarks_in_journal_order_with_what_owes_nothing() {
    let (ledger, server) = control().await;
    let paid = Work { speed: Some(SpeedStep::OneAndAQuarter), ..work(10) };
    let says_zero =
        Work { owed: Owed::ZERO, expected_cached: 4, model: Model::Glm53Flash, ..work(20) };
    let cut = Work { owed: Owed::ZERO, pays: false, model: Model::Qwen38_27b, ..work(30) };
    ledger.settle(paid);
    server.boundary(40);
    ledger.settle(says_zero);
    ledger.settle(cut);
    server.boundary(80);
    server.boundary(120);
    let source = signer(&server);
    let all = [paid, says_zero, cut];
    assert_eq!(source.work(0, 3).await.unwrap(), all, "two work sets and an empty one");
    assert_eq!(source.work(1, 3).await.unwrap(), all[1..], "above the first watermark");
    assert_eq!(source.work(3, 3).await.unwrap(), []);
    let theirs = self::source(&server, OTHER, KeyRole::Auditor);
    assert_eq!(theirs.work(0, 3).await.unwrap(), all, "the same for everyone");
    // The endpoint serves recorded work sets: a range that is not a run of them is refused.
    assert!(matches!(source.work(0, 2).await, Err(EpochError::Corrupt(_))));
    assert!(matches!(source.work(0, 99).await, Err(EpochError::Corrupt(_))));
}

#[tokio::test]
async fn only_the_rate_cards_asked_for_are_read() {
    let (_ledger, server) = control().await;
    for version in 1..=3 {
        server.load_card(version, card(version).as_bytes());
    }
    server.load_card(4, b"not a rate file");
    let source = signer(&server);
    let versions = |cited: &[u32]| cited.iter().map(|v| RateVersion::new(*v)).collect::<Vec<_>>();
    let read = source.rate_cards(&versions(&[3, 1, 9])).await.unwrap();
    let got: Vec<u32> = read.iter().map(|card| card.version().get()).collect();
    assert_eq!(got, [1, 3], "ascending; a version the ledger does not hold is left out");
    assert_eq!(source.rate_cards(&[]).await, Ok(Vec::new()));
    assert!(matches!(source.rate_cards(&versions(&[4])).await, Err(EpochError::Rate(_))));
    let cited = RATE_CARDS_CITED_MAX + 1;
    let many: Vec<RateVersion> = (1..=cited as u32).map(RateVersion::new).collect();
    let before = server.requests();
    assert_eq!(source.rate_cards(&many).await, Err(EpochError::TooManyCards { cited }));
    assert_eq!(server.requests(), before, "refused before it is sent");
}

#[tokio::test]
async fn a_mode_a_commit_is_journalled_once_per_validator() {
    let (_ledger, server) = control().await;
    let (ours, theirs) = (signer(&server), source(&server, OTHER, KeyRole::Signer));
    let commit = Commit { key: 40, row_hash: [3; 32], reveal_round: 77, commit_block: None };
    assert_eq!(ours.commit_at(40).await, Ok(None));
    assert_eq!(ours.commit_landed(40, 5).await, Ok(None), "nothing journalled, nothing landed");
    assert_eq!(ours.record_commit(&commit).await, Ok(commit));
    assert_eq!(ours.record_commit(&commit).await, Ok(commit));
    let other = Commit { row_hash: [4; 32], reveal_round: 78, ..commit };
    assert_eq!(ours.record_commit(&other).await, Ok(commit), "what is journalled stands");
    let landed = Commit { commit_block: Some(1_234), ..commit };
    assert_eq!(ours.commit_landed(40, 1_234).await, Ok(Some(landed)));
    assert_eq!(ours.commit_landed(40, 9_999).await, Ok(Some(landed)), "the first block stands");
    assert_eq!(ours.commit_at(40).await, Ok(Some(landed)));
    assert_eq!(theirs.commit_at(40).await, Ok(None), "each validator's journal is its own");
    assert_eq!(theirs.record_commit(&other).await, Ok(other));
    // The auditor's key reads the journal and writes none of it.
    let auditor = source(&server, VALIDATOR, KeyRole::Auditor);
    assert_eq!(auditor.commit_at(40).await, Ok(Some(landed)));
    assert!(matches!(auditor.record_commit(&commit).await, Err(EpochError::Range(_))));
}

#[tokio::test]
async fn a_refused_request_is_not_retried() {
    let (_ledger, server) = control().await;
    let source = signer(&server);
    let ask = Request::Watermark { key: 40 };
    // The ledger's own refusal, a request control will not take, and the rate: once each.
    server.fault(Fault::Refuse(Refusal::Corrupt));
    assert_eq!(source.ask(&ask).await, Err(EndpointError::Refused(Refusal::Corrupt)));
    assert_eq!(server.requests(), 1);
    assert!(matches!(source.watermark_at(40).await, Err(EpochError::Corrupt(_))));
    server.fault(Fault::Status(403));
    let rejected = EndpointError::Rejected { endpoint: server.url(), status: 403 };
    assert_eq!(source.ask(&ask).await, Err(rejected.clone()));
    assert!(!rejected.is_outage(), "a refusal is no outage");
    assert_eq!(server.requests(), 3);
    server.fault(Fault::Status(429));
    let busy = EndpointError::Down { endpoint: server.url(), what: Outage::Busy };
    assert_eq!(source.ask(&ask).await, Err(busy), "past the rate: asked again next tick, not now");
    assert_eq!(server.requests(), 4);
    // The auditor's key may not write a commit, the signer's no verdict: 403, once.
    server.fault(Fault::None);
    let verdict =
        Verdict { key: 40, hash: [5; 32], ok: true, reason: String::new(), signature: vec![0; 64] };
    assert!(matches!(source.insert_verdict(&verdict, 0).await, Err(EpochError::Range(_))));
    assert_eq!(server.requests(), 5);
}

#[tokio::test]
async fn a_request_control_did_not_answer_is_made_once_more() {
    let (_ledger, server) = control().await;
    let source = signer(&server);
    server.fault(Fault::Unavailable(1));
    assert_eq!(source.watermark_at(40).await, Ok(None), "the second attempt was served");
    assert_eq!(server.requests(), 2);
    // A write too: control stores it once and answers with what is stored.
    server.fault(Fault::Unavailable(1));
    let commit = Commit { key: 40, row_hash: [3; 32], reveal_round: 77, commit_block: None };
    assert_eq!(source.record_commit(&commit).await, Ok(commit));
    assert_eq!(server.requests(), 4);
    server.fault(Fault::Unavailable(9));
    let down = EndpointError::Down { endpoint: server.url(), what: Outage::Status(503) };
    assert_eq!(source.ask(&Request::Watermark { key: 40 }).await, Err(down));
    assert_eq!(server.requests(), 6, "and no third");
}

#[tokio::test]
async fn a_truncated_or_oversize_answer_is_an_error() {
    let (_ledger, server) = control().await;
    let source = signer(&server);
    let ask = Request::CommitAt { key: 40 };
    server.fault(Fault::Cut);
    let cut = EndpointError::Down { endpoint: server.url(), what: Outage::Cut };
    assert_eq!(source.ask(&ask).await, Err(cut));
    server.fault(Fault::Oversize(64 * 1024));
    assert!(matches!(source.ask(&ask).await, Err(EndpointError::Answer(_))));
    assert!(matches!(source.commit_at(40).await, Err(EpochError::Corrupt(_))));
    // Within the bound and not a message of the wire.
    server.fault(Fault::Oversize(100));
    assert!(matches!(source.ask(&ask).await, Err(EndpointError::Answer(_))));
    // A well-formed answer of another request's kind.
    server.fault(Fault::Refuse(Refusal::Range));
    assert_eq!(source.ask(&ask).await, Err(EndpointError::Refused(Refusal::Range)));
}

#[tokio::test]
async fn a_work_set_is_fetched_in_ranges_and_a_tampered_range_is_refused() {
    let (ledger, server) = control().await;
    // Just over one range of 4 MiB at 90 bytes a row.
    let rows: u64 = u64::from(WORK_BYTES_MAX) / 90 + 1_000;
    for n in 1..=rows {
        ledger.settle(work(n));
    }
    server.boundary(40);
    let source = signer(&server).with_limits(Limits::default());
    let read = source.work(0, rows).await.unwrap();
    assert_eq!(read.len() as u64, rows);
    assert_eq!((read[0], read[read.len() - 1]), (work(1), work(rows)));
    let ranges = server.routes().iter().filter(|route| route.ends_with("/work-bytes")).count();
    assert_eq!(ranges, 2, "one set in two ranges");
    assert_eq!(server.requests(), 3, "and the list of sets: three requests for the epoch");
    server.fault(Fault::TamperWork);
    let tampered = source.work(0, rows).await;
    assert_eq!(tampered, Err(EpochError::Corrupt("a work set does not match its hash")));
}

#[tokio::test]
async fn control_away_is_an_outage_that_names_the_endpoint() {
    let (_ledger, server) = control().await;
    let source = signer(&server);
    assert_eq!(source.watermark_at(40).await, Ok(None));
    server.stop();
    let away = source.ask(&Request::Watermark { key: 40 }).await.unwrap_err();
    assert_eq!(away, EndpointError::Down { endpoint: server.url(), what: Outage::NoAnswer });
    assert!(away.is_outage());
    let Err(EpochError::Ledger(text)) = source.watermark_at(40).await else {
        panic!("an outage is the ledger out of reach, never a refusal")
    };
    assert!(text.contains(&server.url()), "{text}");
    server.restart().await;
    assert_eq!(source.watermark_at(40).await, Ok(None), "back, with no new client");
    // Up and silent: the deadline ends the call, twice.
    server.fault(Fault::Stall);
    let began = std::time::Instant::now();
    let stalled = source.ask(&Request::Watermark { key: 40 }).await;
    assert_eq!(
        stalled,
        Err(EndpointError::Down { endpoint: server.url(), what: Outage::TimedOut })
    );
    assert!(began.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn the_keys_are_bound_with_a_rising_generation() {
    let ledger = MemLedger::default();
    let server = Server::start(ledger).await;
    let pair = subxt_signer::sr25519::dev::alice();
    let hotkey = Hotkey::from_public_key(pair.public_key().0);
    let source = source(&server, hotkey, KeyRole::Signer);
    // Unbound, every request is refused: a refusal, not an outage.
    assert!(matches!(source.watermark_at(40).await, Err(EpochError::Range(_))));
    let auditor = auditor_key().public_key();
    let first = source.bind(auditor, |text| pair.sign(text).0).await.unwrap();
    let held = server.binding(&hotkey).unwrap();
    assert_eq!((held.signer, held.auditor), (signer_key().public_key(), auditor));
    assert_eq!(held.generation, first);
    assert_eq!(source.watermark_at(40).await, Ok(None), "bound: served");
    let second = source.bind(auditor, |text| pair.sign(text).0).await.unwrap();
    assert!(second > first, "every binding of a process is above its last");
    assert_eq!(server.binding(&hotkey).unwrap().generation, second);
    // Signed by another key than the hotkey's: refused, and nothing changes.
    let other = subxt_signer::sr25519::dev::bob();
    let forged = source.bind(auditor, |text| other.sign(text).0).await;
    assert_eq!(forged, Err(EndpointError::Rejected { endpoint: server.url(), status: 401 }));
    assert_eq!(server.binding(&hotkey).unwrap().generation, second);
}

#[tokio::test]
async fn a_binding_below_the_one_held_is_refused() {
    let server = Server::start(MemLedger::default()).await;
    let pair = subxt_signer::sr25519::dev::alice();
    let hotkey = Hotkey::from_public_key(pair.public_key().0);
    let ours = source(&server, hotkey, KeyRole::Signer);
    let auditor = auditor_key().public_key();
    let held = ours.bind(auditor, |text| pair.sign(text).0).await.unwrap();
    // The same binding sent again (a retry) is taken; other keys at that generation are not.
    let mut seen = None;
    let replayed = ours.bind(auditor, |text| {
        seen = Some(text.to_vec());
        pair.sign(text).0
    });
    let newer = replayed.await.unwrap();
    assert!(newer > held);
    let text = String::from_utf8(seen.unwrap()).unwrap();
    let expected = format!(
        "sn46.v2.ledger-bind/1\nhotkey={hotkey}\nsigner={}\nauditor={}\ngeneration={newer}",
        sn46_hop::http::hex(&signer_key().public_key()),
        sn46_hop::http::hex(&auditor),
    );
    assert_eq!(text, expected, "the text the hotkey signs, as control builds it");
    // A second process whose clock is behind the binding held: 409, the keys held stay.
    let mut ahead = server.binding(&hotkey).unwrap();
    ahead.generation += 30_000;
    server.hold(ahead);
    let refused = ours.bind(auditor, |text| pair.sign(text).0).await;
    assert_eq!(refused, Err(EndpointError::Rejected { endpoint: server.url(), status: 409 }));
    assert_eq!(server.binding(&hotkey), Some(ahead));
}

#[tokio::test]
async fn the_auditors_key_writes_verdicts_only_and_only_its_own() {
    let (_ledger, server) = control().await;
    let auditor = source(&server, VALIDATOR, KeyRole::Auditor);
    let (key, hash) = (40, [5; 32]);
    let verdict = |ok: bool, by: &SigningKey| Verdict {
        key,
        hash,
        ok,
        reason: if ok { String::new() } else { "price".into() },
        signature: by.sign(&Verdict::signed_bytes(key, &hash, ok)).to_vec(),
    };
    assert_eq!(auditor.verdict(key, &hash).await, Ok(None));
    auditor.insert_verdict(&verdict(false, &auditor_key()), 1).await.unwrap();
    assert_eq!(auditor.verdict(key, &hash).await, Ok(Some(verdict(false, &auditor_key()))));
    // A re-audit adds a verdict; the latest is the one that counts, and the signer reads it.
    auditor.insert_verdict(&verdict(true, &auditor_key()), 2).await.unwrap();
    let signer = signer(&server);
    assert_eq!(signer.verdict(key, &hash).await, Ok(Some(verdict(true, &auditor_key()))));
    assert_eq!(signer.verdict(key, &[7; 32]).await, Ok(None), "a verdict is on one hash");
    // Signed by another key than the bound auditor's, or sent with the signer's: refused.
    let forged = verdict(true, &signer_key());
    assert!(matches!(auditor.insert_verdict(&forged, 3).await, Err(EpochError::Range(_))));
    let own = verdict(false, &auditor_key());
    assert!(matches!(signer.insert_verdict(&own, 3).await, Err(EpochError::Range(_))));
    assert_eq!(signer.verdict(key, &hash).await, Ok(Some(verdict(true, &auditor_key()))));
}

/// An `ok` the auditor genuinely signed for one summary must not pass for another: the answer
/// to a verdict request is on the epoch and the hash asked for, or it is not an answer.
#[tokio::test]
async fn a_verdict_on_another_summary_is_not_the_answer() {
    let (_ledger, server) = control().await;
    let auditor = source(&server, VALIDATOR, KeyRole::Auditor);
    let on = |key: i64, hash: [u8; 32]| Verdict {
        key,
        hash,
        ok: true,
        reason: String::new(),
        signature: auditor_key().sign(&Verdict::signed_bytes(key, &hash, true)).to_vec(),
    };
    auditor.insert_verdict(&on(40, [5; 32]), 1).await.unwrap();
    let signer = signer(&server);
    server.fault(Fault::VerdictOf(40, [5; 32]));
    assert_eq!(signer.verdict(40, &[5; 32]).await, Ok(Some(on(40, [5; 32]))));
    for (key, hash) in [(41, [5; 32]), (40, [6; 32]), (41, [6; 32])] {
        let answered = signer.verdict(key, &hash).await;
        assert!(matches!(answered, Err(EpochError::Corrupt(_))), "{key}: {answered:?}");
        let written = auditor.insert_verdict(&on(key, hash), 2).await;
        assert!(matches!(written, Err(EpochError::Corrupt(_))), "{key}: {written:?}");
    }
}

/// The writer of a verdict is answered with the one that stands on the summary; its time is
/// the one the auditor names, so a later audit's verdict replaces an earlier one's and never
/// the other way round.
#[tokio::test]
async fn a_written_verdict_is_answered_with_the_one_that_stands() {
    let (_ledger, server) = control().await;
    let auditor = source(&server, VALIDATOR, KeyRole::Auditor);
    let (key, hash) = (40, [5; 32]);
    let verdict = |ok: bool| Verdict {
        key,
        hash,
        ok,
        reason: String::new(),
        signature: auditor_key().sign(&Verdict::signed_bytes(key, &hash, ok)).to_vec(),
    };
    assert_eq!(auditor.insert_verdict(&verdict(false), 10).await, Ok(verdict(false)));
    assert_eq!(auditor.insert_verdict(&verdict(true), 20).await, Ok(verdict(true)));
    assert_eq!(auditor.verdict(key, &hash).await, Ok(Some(verdict(true))));
    // An earlier audit's verdict that arrives now, or the same one again, changes nothing.
    assert_eq!(auditor.insert_verdict(&verdict(false), 15).await, Ok(verdict(true)));
    assert_eq!(auditor.insert_verdict(&verdict(false), 20).await, Ok(verdict(true)));
    assert_eq!(auditor.verdict(key, &hash).await, Ok(Some(verdict(true))));
}

/// Control's budget for bodies in flight is full: it answers 503 at once ("reading all it may;
/// retry") without reading the body. The call is made again like any 503, and the verdict sent
/// again is the same one at the same time. A time control could not take as the verdict's (past
/// the signing window ahead of the request's own) is refused, and nothing is stored.
#[tokio::test]
async fn a_verdict_is_sent_again_unchanged_when_control_is_busy_and_refused_ahead_of_its_time() {
    let (ledger, server) = control().await;
    let auditor = source(&server, VALIDATOR, KeyRole::Auditor);
    let (key, hash) = (40, [5; 32]);
    let verdict = |ok: bool| Verdict {
        key,
        hash,
        ok,
        reason: String::new(),
        signature: auditor_key().sign(&Verdict::signed_bytes(key, &hash, ok)).to_vec(),
    };
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap();
    let ahead = u64::try_from(since.as_millis()).unwrap() + wire::SKEW_MS_MAX + 60_000;
    let refused = auditor.insert_verdict(&verdict(true), ahead).await;
    assert!(matches!(refused, Err(EpochError::Range(_))), "{refused:?}");
    assert_eq!(auditor.verdict(key, &hash).await, Ok(None));
    let before = server.requests();
    server.fault(Fault::Busy(1));
    assert_eq!(auditor.insert_verdict(&verdict(true), 10).await, Ok(verdict(true)));
    assert_eq!(server.requests() - before, 2, "made once more");
    // It stands at 10 exactly: a verdict given at 10 is no later one, one given at 11 is.
    let direct = ledger.source(VALIDATOR);
    assert_eq!(direct.insert_verdict(&verdict(false), 10).await, Ok(verdict(true)));
    assert_eq!(direct.insert_verdict(&verdict(false), 11).await, Ok(verdict(false)));
    // A control that stays busy is an outage like any other, not a refusal.
    server.fault(Fault::Busy(9));
    let down = EndpointError::Down { endpoint: server.url(), what: Outage::Status(503) };
    assert_eq!(auditor.ask(&Request::Verdict { key, hash }).await, Err(down));
}

/// An `ok` is stored and its answer lost; before the adapter tries again, a later audit refuses
/// the summary. The second try is the same verdict at the same time (the auditor's, in the
/// signed body), so it does not overtake the refusal: were it ordered by when each try was
/// signed, the old `ok` would stand again and a real row go out after a failed audit.
#[tokio::test]
async fn a_verdict_tried_again_keeps_its_time_and_never_overtakes_a_later_one() {
    let (ledger, server) = control().await;
    let slow = Limits { pause: Duration::from_millis(250), ..QUICK };
    let auditor = source(&server, VALIDATOR, KeyRole::Auditor).with_limits(slow);
    let (key, hash) = (40, [5; 32]);
    let verdict = |ok: bool| Verdict {
        key,
        hash,
        ok,
        reason: String::new(),
        signature: auditor_key().sign(&Verdict::signed_bytes(key, &hash, ok)).to_vec(),
    };
    server.fault(Fault::LoseAnswer(1));
    let direct = ledger.source(VALIDATOR);
    let later = async {
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(direct.verdict(key, &hash).await, Ok(Some(verdict(true))), "the first try");
        direct.insert_verdict(&verdict(false), 20).await
    };
    let ok = verdict(true);
    let (answer, later) = tokio::join!(auditor.insert_verdict(&ok, 10), later);
    assert_eq!(later, Ok(verdict(false)));
    assert_eq!(server.requests(), 2, "tried again after the lost answer");
    assert_eq!(answer, Ok(verdict(false)), "the answer is what stands");
    assert_eq!(auditor.verdict(key, &hash).await, Ok(Some(verdict(false))));
}

/// The ledger's refusals of a write come back as the source's own errors, each by its name.
#[tokio::test]
async fn a_refused_settlement_or_summary_is_the_ledgers_own_error() {
    let (_ledger, server) = control().await;
    let source = signer(&server);
    server.fault(Fault::Refuse(Refusal::NotTheSettlement));
    let refused = source.store_payouts(40, &[5; 32], &[]).await;
    assert_eq!(refused, Err(EpochError::NotTheSettlement));
    server.fault(Fault::Refuse(Refusal::NotTheStart));
    assert_eq!(source.payout_rows(40).await, Err(EpochError::NotTheStart));
    assert_eq!(server.requests(), 2, "a refusal is an answer: nothing is asked again");
}

/// Control takes no binding of generation 0 (no time of signing): 400, and nothing is bound.
/// The adapter's generation is a time, or one above its last: never 0.
#[tokio::test]
async fn a_binding_of_generation_zero_is_no_request() {
    use hyper_util::client::legacy::Client;
    let server = Server::start(MemLedger::default()).await;
    let pair = subxt_signer::sr25519::dev::alice();
    let hotkey = Hotkey::from_public_key(pair.public_key().0);
    let hex = sn46_hop::http::hex;
    let body = serde_json::json!({
        "hotkey": hotkey.to_string(),
        "signer_key": hex(&signer_key().public_key()),
        "auditor_key": hex(&auditor_key().public_key()),
        "generation": 0,
        "signature": hex(&[0; 64]),
    });
    let body = http_body_util::Full::new(bytes::Bytes::from(body.to_string()));
    let request = hyper::Request::post(format!("{}{}", server.url(), sn46_endpoint::bind::BIND));
    let client = Client::builder(hyper_util::rt::TokioExecutor::new()).build_http();
    let answer = client.request(request.body(body).unwrap()).await.unwrap();
    assert_eq!(answer.status().as_u16(), 400);
    assert_eq!(server.binding(&hotkey), None);
    let source = source(&server, hotkey, KeyRole::Signer);
    let bound = source.bind(auditor_key().public_key(), |text| pair.sign(text).0).await;
    assert!(bound.unwrap() > 0);
}

#[test]
fn only_a_plain_http_or_https_url_is_an_endpoint() {
    let made = |url: &str| HttpSource::new(url, VALIDATOR, KeyRole::Signer, signer_key());
    for url in [
        "https://control.example/",
        "http://127.0.0.1:8046",
        "http://localhost:8046",
        "http://[::1]:8046/",
    ] {
        assert!(made(url).is_ok(), "{url}");
    }
    for url in [
        "postgres://sn46_validator@db:5432/sn46",
        "control.example",
        "https://c.example/v1",
        "",
        // Plain http leaves this host only by mistake: the answers decide what is paid.
        "http://control.example",
        "http://10.0.0.7:8046",
        "http://127.0.0.1.example:8046",
        "https://user:hunter2@control.example",
    ] {
        assert!(matches!(made(url), Err(EndpointError::Url(_))), "{url}");
    }
    // A config left from the database days holds a password in this field: the refusal, which
    // goes to the journal, never repeats the URL.
    for url in ["postgres://sn46:hunter2@db.example:5432/sn46", "https://sn46:hunter2@c.example"] {
        let text = made(url).unwrap_err().to_string();
        assert!(!text.contains("hunter2") && !text.contains("db.example"), "{text}");
    }
}

#[test]
fn a_key_file_holds_a_seed_and_nothing_else_is_taken() {
    use sn46_endpoint::keys::{KeyFileError, load_key};
    let dir = std::env::temp_dir().join(format!("sn46-endpoint-keys-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = |name: &str| dir.join(name).to_str().unwrap().to_owned();
    std::fs::write(path("good"), format!("{}\n", "2a".repeat(32))).unwrap();
    assert_eq!(load_key(&path("good")).unwrap().public_key(), signer_key().public_key());
    std::fs::write(path("short"), "2a2a").unwrap();
    std::fs::write(path("long"), "2a".repeat(4_000)).unwrap();
    for name in ["short", "long"] {
        let refused = load_key(&path(name)).unwrap_err();
        assert_eq!(refused, KeyFileError::NotASeed { path: path(name) });
        assert!(!refused.to_string().contains("2a2a"), "the file's content is never shown");
    }
    assert!(matches!(load_key(&path("none")), Err(KeyFileError::Read { .. })));
    std::fs::remove_dir_all(&dir).unwrap();
}
