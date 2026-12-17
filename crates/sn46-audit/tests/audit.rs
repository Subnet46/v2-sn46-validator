//! The auditor passes an honest close and fails a summary that is not the ledger's, not the
//! signer's, or forced (PRD P6 "Tests": the auditor rejects a wrong summary and any change inside
//! the watermarks).

mod common;

use common::{TestDb, auditor_key, chain, close_like_the_signer, config, last_epoch, signer_key};
use sn46_audit::{Outcome, Subject, audit_epoch, record_verdict, verdict_is_ok};
use sn46_chain::ChainClient;
use sn46_epoch::source::{EpochSource, PayoutRow, StoredSummary};
use sn46_hop::signed::{sign_summary, summary_hash};
use sn46_types::epoch::{ConsensusMode, EpochSummary};
use sn46_types::ids::Hotkey;

#[tokio::test(flavor = "multi_thread")]
async fn an_honest_close_is_audited_ok_and_the_signed_verdict_lets_the_row_out() {
    let Some(db) = TestDb::new("an_honest_close_is_audited_ok").await else { return };
    let fake = chain(ConsensusMode::Null, false);
    db.settle(1, &[(1, 1_000), (2, 1_200)]).await;
    fake.advance(fake.blocks_to_epoch());
    let claim = last_epoch(&fake).await;
    let stored = close_like_the_signer(&db, &fake, claim).await;
    let client = fake.client(Hotkey::from_public_key(common::VALIDATOR));
    let signer = signer_key().public_key();
    let outcome =
        audit_epoch(&db.source(), &client, &config(), stored.key, common::expected(&signer))
            .await
            .unwrap();
    assert_eq!(outcome, Outcome::Ok { lines: 1 });
    let verdict = record_verdict(
        &db.source(),
        &auditor_key(),
        Subject { key: stored.key, hash: stored.hash },
        &outcome,
        1,
    )
    .await
    .unwrap();
    assert!(verdict_is_ok(&verdict, &auditor_key().public_key()));
    assert!(!verdict_is_ok(&verdict, &signer), "only the auditor's key counts");
    let read = db.source().verdict(stored.key, &stored.hash).await.unwrap().unwrap();
    assert_eq!(read, verdict);
    db.finish().await;
}

/// The payout line of `summary`'s one miner as the signer would write it: a claim of 1,000,
/// `credited` of it paid, the rest carried on (the ledger stores no line that does not add up).
async fn settle_as(db: &TestDb, summary: &StoredSummary, credited: u64) {
    let owed = |units| sn46_types::units::Owed::new(sn46_types::units::Units::new(units));
    let row = PayoutRow {
        uid: sn46_types::ids::Uid::new(5),
        hotkey: Hotkey::from_public_key(common::MINER),
        claim: owed(1_000),
        credited: sn46_types::units::Units::new(credited),
        carried: owed(1_000 - credited),
        dust_written_off: owed(0),
        idle_epochs: Some(0),
    };
    db.source().store_payouts(summary.key, &summary.hash, &[row]).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_summary_the_ledger_does_not_give_or_the_signer_did_not_sign_fails() {
    let Some(db) = TestDb::new("a_summary_the_ledger_does_not_give_fails").await else { return };
    let fake = chain(ConsensusMode::Null, false);
    db.settle(1, &[(1, 1_000)]).await;
    fake.advance(fake.blocks_to_epoch());
    let claim = last_epoch(&fake).await;
    let honest = close_like_the_signer(&db, &fake, claim).await;
    let client = fake.client(Hotkey::from_public_key(common::VALIDATOR));
    let signer = signer_key().public_key();
    // Signed by another key: refused before anything is read.
    let stranger = sn46_hop::crypto::SigningKey::from_seed(&[99; 32]).unwrap().public_key();
    let outcome =
        audit_epoch(&db.source(), &client, &config(), honest.key, common::expected(&stranger))
            .await
            .unwrap();
    assert!(matches!(outcome, Outcome::Fail { why: "signature", .. }), "{outcome:?}");
    // A summary claiming more than the ledger holds, properly signed, stored for the next epoch.
    fake.advance(fake.blocks_to_epoch());
    let next = last_epoch(&fake).await;
    settle_as(&db, &honest, 0).await;
    let mut forged = close_like_the_signer(&db, &fake, next).await;
    let mut summary = EpochSummary::parse(&forged.bytes).unwrap();
    let line = summary.miners.first_mut().unwrap();
    line.claim = sn46_types::units::Owed::new(sn46_types::units::Units::new(1_000_000));
    forged = StoredSummary {
        hash: summary_hash(&summary),
        bytes: summary.to_bytes(),
        signature: sign_summary(&signer_key(), &summary).to_vec(),
        ..forged
    };
    db.sql(&format!("DELETE FROM validator.summaries WHERE epoch = {}", forged.key)).await.unwrap();
    db.source().store_summary(&forged).await.unwrap();
    let outcome =
        audit_epoch(&db.source(), &client, &config(), forged.key, common::expected(&signer))
            .await
            .unwrap();
    assert!(matches!(outcome, Outcome::Fail { why: "recomputed", .. }), "{outcome:?}");
    let _ = client.head().await.unwrap();
    db.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_carried_balance_the_credits_do_not_leave_fails_the_next_audit() {
    let Some(db) = TestDb::new("a_carried_balance_the_credits_do_not_leave").await else { return };
    let fake = chain(ConsensusMode::Null, false);
    db.settle(1, &[(1, 1_000)]).await;
    fake.advance(fake.blocks_to_epoch());
    let first = close_like_the_signer(&db, &fake, last_epoch(&fake).await).await;
    fake.advance(fake.blocks_to_epoch());
    // The signer wrote 400 credited and 600 carried on a 1,000 claim the chain credited
    // nothing of: the line adds up, and is not what the chain says.
    settle_as(&db, &first, 400).await;
    let next = close_like_the_signer(&db, &fake, last_epoch(&fake).await).await;
    let client = fake.client(Hotkey::from_public_key(common::VALIDATOR));
    let signer = signer_key().public_key();
    let outcome =
        audit_epoch(&db.source(), &client, &config(), next.key, common::expected(&signer))
            .await
            .unwrap();
    assert!(matches!(outcome, Outcome::Fail { why: "previous settlement", .. }), "{outcome:?}");
    db.finish().await;
}

/// Cost-plus (ADR 0003 addendum): the auditor recomputes each settlement's owed from its card's
/// cost for the provider and the bonus for the speed step. An honest close passes; one settlement
/// paid at the wrong step, still under the card's ceiling, fails with "owed".
#[tokio::test(flavor = "multi_thread")]
async fn every_cost_plus_settlement_is_recomputed_from_cost_and_speed() {
    use sn46_types::ids::Provider;
    use sn46_types::routing::SpeedStep;
    let honest = [
        (Provider::DeepInfra, None, 1_540_000),
        (Provider::DeepInfra, Some(SpeedStep::OneAndAHalf), 1_680_000),
        (Provider::Engy, Some(SpeedStep::One), 690_000),
    ];
    // `None`: no database (SN46_LEDGER_TEST_URL unset), skipped like the other database tests.
    let Some(verdict) = audit_cost_plus("cost_plus_honest", &honest).await else { return };
    assert_eq!(verdict, Ok(()));
    let mut wrong = honest;
    wrong[2].2 = 720_000; // Engy at the fastest step's bonus, recorded at 1.0
    assert_eq!(audit_cost_plus("cost_plus_wrong", &wrong).await, Some(Err("owed")));
}

/// Settles 1_000-prompt-token answers at (provider, speed, owed) on a cost-plus card with the
/// launch costs of DeepInfra and Engy, closes the epoch and audits it. `None` without a database.
async fn audit_cost_plus(
    name: &str,
    work: &[(sn46_types::ids::Provider, Option<sn46_types::routing::SpeedStep>, u64)],
) -> Option<Result<(), &'static str>> {
    let card = "version = 2\nmodel = \"deepseek-ai/DeepSeek-V4.1-Flash-1017\"\n\
        price = { prompt = 3000, cached = 54, completion = 12000 }\nbonus_min = 10\n\
        bonus_max = 20\n[provider_costs]\ndeepinfra = { prompt = 1400, cached = 40, completion = \
        4200 }\nengy = { prompt = 600, cached = 60, completion = 2400 }\n";
    let work: Vec<_> = work.iter().map(|&(p, s, owed)| (p, s, 0, owed)).collect();
    audit_on_card(name, card, &work).await
}

/// Reference (ADR 0027): the auditor recomputes each settlement's owed from the card's rate, the
/// speed step's bonus and the record's expected cached tokens, whatever the provider costs. An
/// honest close passes; one paid as if nothing were expected cached fails with "owed".
#[tokio::test(flavor = "multi_thread")]
async fn every_reference_settlement_is_recomputed_from_r_speed_and_expected_cached() {
    use sn46_types::ids::Provider;
    use sn46_types::routing::SpeedStep;
    let card = "version = 2\nmodel = \"deepseek-ai/DeepSeek-V4.1-Flash-1017\"\n\
        price = { prompt = 3000, cached = 54, completion = 12000 }\nbonus_min = 10\n\
        bonus_max = 20\nreference = { prompt = 1500, cached = 45, completion = 7100 }\n\
        [provider_costs]\ndeepinfra = { prompt = 1400, cached = 40, completion = 4200 }\n\
        engy = { prompt = 600, cached = 60, completion = 2400 }\n";
    // 1_000 prompt tokens each: 1_000 x 1_500 x 1.1; (600 x 45 + 400 x 1_500) x 1.2;
    // 1_000 x 45 x 1.15.
    let honest = [
        (Provider::DeepInfra, None, 0, 1_650_000),
        (Provider::Engy, Some(SpeedStep::OneAndAHalf), 600, 752_400),
        (Provider::DeepInfra, Some(SpeedStep::One), 1_000, 51_750),
    ];
    let Some(verdict) = audit_on_card("reference_honest", card, &honest).await else { return };
    assert_eq!(verdict, Ok(()));
    let mut wrong = honest;
    wrong[1].3 = 1_800_000; // paid on all 1_000 as fresh with 600 expected cached
    assert_eq!(audit_on_card("reference_wrong", card, &wrong).await, Some(Err("owed")));
}

/// Settles 1_000-prompt-token answers at (provider, speed, expected cached, owed) on `card`
/// (version 2), closes the epoch and audits it. `None` without a database.
async fn audit_on_card(
    name: &str,
    card: &str,
    work: &[(sn46_types::ids::Provider, Option<sn46_types::routing::SpeedStep>, u64, u64)],
) -> Option<Result<(), &'static str>> {
    use sn46_types::ids::{RateVersion, UnixMillis};
    use sn46_types::record::{Seq, SettlementFields, SettlementRecord};
    use sn46_types::units::{Amount, Units};
    let db = TestDb::new(name).await?;
    db.sql(&format!("INSERT INTO ledger.rate_cards VALUES (2, convert_to('{card}', 'UTF8'), 0)"))
        .await
        .unwrap();
    let batch: Vec<_> = work
        .iter()
        .enumerate()
        .map(|(i, &(provider, speed, expected_cached, owed))| {
            let base = *common::record(i as u128 + 1, 1_000).fields();
            let owed = Amount::new(Units::new(owed));
            let rate_version = RateVersion::new(2);
            let f =
                SettlementFields { provider, speed, rate_version, owed, expected_cached, ..base };
            (Seq::new(i as u64 + 1), SettlementRecord::new(f).unwrap())
        })
        .collect();
    db.ledger.settle_batch(&batch, UnixMillis::new(common::NOW)).await.unwrap();
    let fake = chain(ConsensusMode::Null, false);
    fake.advance(fake.blocks_to_epoch());
    let stored = close_like_the_signer(&db, &fake, last_epoch(&fake).await).await;
    let client = fake.client(Hotkey::from_public_key(common::VALIDATOR));
    let signer = signer_key().public_key();
    let outcome =
        audit_epoch(&db.source(), &client, &config(), stored.key, common::expected(&signer)).await;
    db.finish().await;
    match outcome.unwrap() {
        Outcome::Ok { .. } => Some(Ok(())),
        Outcome::Fail { why, .. } => Some(Err(why)),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_pool_is_valued_at_the_moving_price_and_the_auditor_checks_it_against_its_quote() {
    let Some(db) = TestDb::new("the_pool_is_valued_at_the_moving_price").await else { return };
    let fake = chain(ConsensusMode::Null, false);
    db.settle(1, &[(1, 1_000)]).await;
    // The moving price doubles before the epoch ends: the close values alpha twice as high.
    fake.set_moving_price(common::MOVING_PRICE_BITS * 2);
    fake.advance(fake.blocks_to_epoch());
    let stored = close_like_the_signer(&db, &fake, last_epoch(&fake).await).await;
    let summary = EpochSummary::parse(&stored.bytes).unwrap();
    assert_eq!(summary.pool.units_per_alpha(), common::UNITS_PER_ALPHA * 2);
    let client = fake.client(Hotkey::from_public_key(common::VALIDATOR));
    let signer = signer_key().public_key();
    let (config, source) = (config(), db.source());
    let audit = |cents| {
        let expected = sn46_audit::Expected { signer: &signer, tao_usd_cents: cents };
        audit_epoch(&source, &client, &config, stored.key, expected)
    };
    assert_eq!(audit(Some(common::TAO_CENTS)).await.unwrap(), Outcome::Ok { lines: 1 });
    // A quote twice the signer's, or none at all: the price is not checked, the audit fails.
    for (cents, word) in [(Some(common::TAO_CENTS * 2), "price"), (None, "no_quote")] {
        let outcome = audit(cents).await.unwrap();
        assert!(matches!(outcome, Outcome::Fail { why, .. } if why == word), "{outcome:?}");
    }
    db.finish().await;
}
