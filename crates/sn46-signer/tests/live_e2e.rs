//! The signer end to end on a real chain (PRD P6 "On the local chain"): work settled in the
//! ledger is closed, audited and paid by the row of the next epoch with the miner weighted,
//! settled against what the chain credited; a forced audit failure puts the burn row back.
//!
//! Runs only with `SN46_E2E_CHAIN_URL` (one of our test chains), `SN46_E2E_STATE` (the state file
//! `campaigns/signer-20261201/do-subnet-setup.py` writes) and `SN46_LEDGER_TEST_URL`; otherwise
//! SKIPPED. It takes several real epochs. The chain URL must name a local host or one of the
//! comma-separated hosts in `SN46_E2E_TEST_CHAINS` (a remote test chain is named only there).
#![allow(clippy::unwrap_used, clippy::disallowed_macros)]

#[path = "../../sn46-audit/tests/common/mod.rs"]
mod common;

use std::time::{Duration, Instant};

use common::{TestDb, auditor_key, signer_key};
use sn46_audit::{Outcome, Subject, audit_epoch, record_verdict};
use sn46_chain::ChainChecks;
use sn46_chain::ChainClient;
use sn46_chain::live::LiveChain;
use sn46_epoch::close::EpochConfig;
use sn46_epoch::source::{EpochSource, StoredSummary};
use sn46_epoch::store::PgSource;
use sn46_log::Level;
use sn46_log::sink::Logger;
use sn46_signer::cycle::audit::Auditor;
use sn46_signer::cycle::{Faults, Primary};
use sn46_signer::{Signer, SignerError};
use sn46_types::ids::{
    AttemptNo, CustomerId, Hotkey, KeyId, Model, Netuid, Network, Payee, Provider, RateVersion,
    RequestId, RouterInstance, SlotId, SlotNo, Uid, UnixMillis,
};
use sn46_types::money::Funding;
use sn46_types::outcome::Served;
use sn46_types::record::{HedgeRole, LeasePart, Seq, SettlementFields, SettlementRecord};
use sn46_types::request::Caller;
use sn46_types::units::{Amount, TokenCounts, Tokens, Units};
use subxt_signer::SecretUri;
use subxt_signer::sr25519::Keypair;

const LOCAL_CHAINS: [&str; 2] = ["127.0.0.1", "localhost"];

struct Env {
    url: String,
    state: serde_json::Value,
}

fn env(test: &str) -> Option<Env> {
    let (Ok(url), Ok(path)) =
        (std::env::var("SN46_E2E_CHAIN_URL"), std::env::var("SN46_E2E_STATE"))
    else {
        eprintln!("SKIPPED {test}: SN46_E2E_CHAIN_URL and SN46_E2E_STATE are not set");
        return None;
    };
    let extra = std::env::var("SN46_E2E_TEST_CHAINS").unwrap_or_default();
    let mut hosts = LOCAL_CHAINS.into_iter().chain(extra.split(',').map(str::trim));
    assert!(hosts.any(|h| !h.is_empty() && url.contains(h)), "our test chains only");
    let state = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    Some(Env { url, state })
}

impl Env {
    /// `SN46_E2E_CHAIN_CHECKS=localnet` for a test chain whose build changes defaults (DO).
    fn checks(&self) -> ChainChecks {
        ChainChecks::parse(std::env::var("SN46_E2E_CHAIN_CHECKS").ok().as_deref()).unwrap()
    }

    fn netuid(&self) -> Netuid {
        Netuid::new(u16::try_from(self.state["netuid"].as_u64().unwrap()).unwrap())
    }
    fn uid(&self, name: &str) -> Uid {
        Uid::new(u16::try_from(self.state["accounts"][name]["uid"].as_u64().unwrap()).unwrap())
    }
    fn hotkey(&self, name: &str) -> Hotkey {
        self.state["accounts"][name]["hotkey"].as_str().unwrap().parse().unwrap()
    }
    fn pair(&self, name: &str) -> Keypair {
        let uri: SecretUri =
            self.state["accounts"][name]["hotkey_uri"].as_str().unwrap().parse().unwrap();
        Keypair::from_uri(&uri).unwrap()
    }
    fn config(&self) -> EpochConfig {
        let burn = self.state["burn_uid"].as_u64().map_or(0, |b| u16::try_from(b).unwrap());
        EpochConfig {
            network: Network::Local,
            netuid: self.netuid(),
            burn_uid: Uid::new(burn),
            validator: self.hotkey("validator"),
        }
    }
}

struct InProcess {
    store: PgSource,
    chain: LiveChain,
    config: EpochConfig,
}

impl Auditor for InProcess {
    async fn audit(&self, key: i64, force_fail: bool) -> Result<(), SignerError> {
        let signer = signer_key().public_key();
        let mut outcome =
            audit_epoch(&self.store, &self.chain, &self.config, key, common::expected(&signer))
                .await
                .unwrap();
        if force_fail {
            outcome = Outcome::Fail { why: "forced", detail: "forced".into() };
        }
        let hash = self.store.summary_at(key).await.unwrap().unwrap().hash;
        // Each audit is later than the one before: a verdict replaces only an older one.
        static AT_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let at_ms = AT_MS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        record_verdict(&self.store, &auditor_key(), Subject { key, hash }, &outcome, at_ms)
            .await
            .unwrap();
        Ok(())
    }
}

/// How many times the pool is worth more here than at the price the claims below were sized for
/// (`common::UNITS_PER_ALPHA`): the test quote is a cent, the chain's moving price is its own, so
/// every claim is scaled by it to keep its share of the pool (and the miner's weight) the same.
async fn claim_scale(chain: &LiveChain, e: &Env) -> u64 {
    let head = chain.head().await.unwrap().block;
    let bits = chain.moving_price_at(e.netuid(), head).await.unwrap();
    let units = sn46_epoch::view::units_per_alpha_from(bits, common::TAO_CENTS).unwrap();
    (units / common::UNITS_PER_ALPHA).max(1)
}

fn record(request: u128, owed: u64, uid: Uid, hotkey: Hotkey) -> SettlementRecord {
    let charge = |u| Amount::new(Units::new(u));
    // The test card pays one unit per prompt token, so `owed` prompt tokens are owed `owed`
    // units: the auditor recomputes every settlement's owed from its card.
    let tokens =
        Tokens::new(TokenCounts { prompt: owed, cached: 0, completion: 0, reasoning: 0 }).unwrap();
    SettlementRecord::new(SettlementFields {
        expected_cached: 0,
        request: RequestId::from_random(request),
        caller: Caller { customer: CustomerId::new(1), key: KeyId::new(1) },
        held: charge(owed * 2),
        priced: charge(owed * 3 / 2),
        charged: charge(owed * 3 / 2),
        shortfall: charge(0),
        owed: Amount::new(Units::new(owed)),
        parts: [
            LeasePart { token: 0, amount: charge(0) },
            LeasePart { token: 0, amount: charge(0) },
        ],
        served: Served::Completed { provider: tokens, ours: None },
        funding: Funding::Cash,
        attempt: AttemptNo::from_wire(1).unwrap(),
        router: RouterInstance::new(1),
        payee: Payee::Uid(uid),
        slot: Some(SlotId { hotkey, no: SlotNo::new(1).unwrap() }),
        group: 0,
        provider: Provider::DeepInfra,
        model: Model::DeepSeekV41Flash,
        rate_version: RateVersion::new(1),
        ttft_ms: 300,
        tokens_per_sec: 80,
        hedge: HedgeRole::None,
        speed: None,
        recovered: false,
        at: UnixMillis::new(common::NOW),
    })
    .unwrap()
}

type Live = Primary<LiveChain, PgSource, InProcess>;

/// One tick, control's boundary job before it: the watermark of the epoch that last ended.
async fn tick(p: &mut Live, db: &TestDb) -> Result<(), SignerError> {
    let end = p.signer.chain.subnet(p.signer.config.netuid).await?.last_epoch_block;
    db.boundary(i64::try_from(end.get()).unwrap()).await;
    let report = p.tick().await;
    report.failures().next().map_or(Ok(()), |(_, _, failure)| Err(failure.error.clone()))
}

/// The summary `summary` was built on.
async fn before(p: &Live, summary: &StoredSummary) -> Option<StoredSummary> {
    let previous = summary.previous?;
    p.signer.source.summary_at(previous.key).await.unwrap()
}

/// Ticks until `boundaries` more epoch boundaries have passed (bounded by `limit`).
async fn run_epochs(p: &mut Live, db: &TestDb, boundaries: u32, limit: Duration) {
    let netuid = p.signer.config.netuid;
    let start = Instant::now();
    let mut seen = p.signer.chain.subnet(netuid).await.unwrap().last_epoch_block;
    let mut passed = 0;
    while passed < boundaries {
        assert!(start.elapsed() < limit, "the chain did not reach {boundaries} boundaries in time");
        if let Err(e) = tick(p, db).await {
            eprintln!("tick: {e}");
        }
        let now = p.signer.chain.subnet(netuid).await.unwrap().last_epoch_block;
        if now > seen {
            passed += 1;
            seen = now;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// Ticks until `done` or `limit`; whether `done` was reached.
async fn tick_until(
    p: &mut Live,
    db: &TestDb,
    limit: Duration,
    done: impl Fn(&Live) -> bool,
) -> bool {
    let start = Instant::now();
    while !done(p) && start.elapsed() < limit {
        if let Err(e) = tick(p, db).await {
            eprintln!("tick: {e}");
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    done(p)
}

#[tokio::test(flavor = "multi_thread")]
async fn work_is_paid_by_the_next_epochs_row_and_a_forced_audit_failure_burns() {
    let Some(e) = env("work_is_paid_by_the_next_epochs_row") else { return };
    // The two live tests write rows with one validator key: each needs its own subnet, so this one
    // never runs on the Null subnet `credits_are_the_row_share` uses (Codex pass 1).
    if e.state["mode"] == "Null" {
        eprintln!("SKIPPED work_is_paid_by_the_next_epochs_row: the Null subnet's state file");
        return;
    }
    let Some(db) = TestDb::new("work_is_paid_by_the_next_epochs_row").await else { return };
    let chain = LiveChain::connect_with(&e.url, e.pair("validator"), e.checks()).await.unwrap();
    let tempo = u64::from(chain.subnet(e.netuid()).await.unwrap().tempo);
    let epoch = Duration::from_secs(tempo.saturating_mul(13));
    let scale = claim_scale(&chain, &e).await;
    let auditor = InProcess {
        store: db.store.source(e.hotkey("validator")),
        chain: LiveChain::connect_with(&e.url, e.pair("validator"), e.checks()).await.unwrap(),
        config: e.config(),
    };
    let signer = Signer {
        source: db.store.source(e.hotkey("validator")),
        chain,
        config: e.config(),
        key: signer_key(),
        auditor: auditor_key().public_key(),
        hotkey: e.hotkey("validator"),
    };
    let (log, _w) = Logger::start(std::io::stdout(), Level::Info, 1_000).unwrap();
    let mut p = Primary::new(signer, auditor, Faults::default(), common::quote(), log);
    tick(&mut p, &db).await.unwrap();
    let (m1, m1_hot) = (e.uid("m1"), e.hotkey("m1"));
    let batch: Vec<_> = (0..3u64)
        .map(|i| (Seq::new(i + 1), record(u128::from(i) + 1, 1_000 * scale, m1, m1_hot)))
        .collect();
    db.ledger.settle_batch(&batch, UnixMillis::new(common::NOW)).await.unwrap();
    // Boundary 1 closes the work; boundary 2 pays it and settles.
    run_epochs(&mut p, &db, 2, epoch * 3).await;
    // The boundary that pays is seen by the loop above, maybe before a tick acted on it.
    let paid = tick_until(&mut p, &db, epoch * 2, |p| p.last_settlement().is_some()).await;
    assert!(paid, "the paid epoch was settled");
    let settled = p.last_settlement().expect("the paid epoch was settled");
    let line = settled.lines.iter().find(|l| l.hotkey == m1_hot).expect("the miner's line");
    println!("settled: claim {:?} credited {:?}", line.carried.claim, line.credited);
    assert!(line.credited.get() > 0, "the chain paid the miner: {line:?}");
    // A forced audit failure: the next row is burn and the claim is carried.
    p.faults.force_fail_audit = true;
    db.ledger
        .settle_batch(
            &[(Seq::new(10), record(10, 1_000 * scale, m1, m1_hot))],
            UnixMillis::new(common::NOW),
        )
        .await
        .unwrap();
    run_epochs(&mut p, &db, 2, epoch * 3).await;
    let ours =
        p.signer.chain.metagraph(e.netuid()).await.unwrap().uid_of(&e.hotkey("validator")).unwrap();
    let stored = p.signer.chain.weights(e.netuid(), ours).await.unwrap();
    println!("stored after the forced failure: {stored:?}");
    assert_eq!(stored, vec![(e.config().burn_uid, 65_535)], "the burn row is stored");
    db.finish().await;
}

/// The signer, its in-process auditor and a primary over `e`'s chain and `db`.
async fn primary_for(e: &Env, db: &TestDb) -> Live {
    let chain = LiveChain::connect_with(&e.url, e.pair("validator"), e.checks()).await.unwrap();
    let auditor = InProcess {
        store: db.store.source(e.hotkey("validator")),
        chain: LiveChain::connect_with(&e.url, e.pair("validator"), e.checks()).await.unwrap(),
        config: e.config(),
    };
    let signer = Signer {
        source: db.store.source(e.hotkey("validator")),
        chain,
        config: e.config(),
        key: signer_key(),
        auditor: auditor_key().public_key(),
        hotkey: e.hotkey("validator"),
    };
    let (log, _w) = Logger::start(std::io::stdout(), Level::Info, 1_000).unwrap();
    Primary::new(signer, auditor, Faults::default(), common::quote(), log)
}

/// What the paying epoch did, read back from the chain and printed as one evidence line.
async fn evidence(p: &Live, e: &Env, key: i64) -> (Vec<(Hotkey, u64)>, Vec<(Hotkey, u64, u64)>) {
    let chain = &p.signer.chain;
    let netuid = e.netuid();
    let validator = e.hotkey("validator");
    let stored = p.signer.source.summary_at(key).await.unwrap().unwrap();
    let summary = sn46_types::epoch::EpochSummary::parse(&stored.bytes).unwrap();
    let paid_at =
        sn46_epoch::view::paying_boundary(chain, netuid, summary.claim_epoch.end(), &validator)
            .await
            .unwrap()
            .unwrap();
    let before = sn46_types::ids::Block::new(paid_at.get() - 1);
    let emitted = chain.miner_emission_at(netuid, paid_at).await.unwrap().unwrap();
    let pool: u64 = emitted.iter().sum();
    let row = chain.weights_at(netuid, e.uid("validator"), before).await.unwrap();
    let shares = sn46_payout::credit::row_shares(pool, &row);
    let rows = p.signer.source.payout_rows(key).await.unwrap();
    let credits =
        sn46_epoch::view::credits_at(chain, netuid, &validator, &summary, paid_at).await.unwrap();
    let mut alpha = Vec::new();
    for name in ["m1", "m2", "validator"] {
        let hotkey = e.hotkey(name);
        let after = chain.hotkey_alpha_at(netuid, &hotkey, paid_at).await.unwrap();
        let earlier = chain.hotkey_alpha_at(netuid, &hotkey, before).await.unwrap();
        let uid = usize::from(e.uid(name).get());
        alpha.push((hotkey, after.saturating_sub(earlier), emitted.get(uid).copied().unwrap_or(0)));
    }
    let line = serde_json::json!({
        "claim_epoch": key, "paid_at": paid_at.get(), "pool_rao": pool,
        "pending_before_rao": chain.pending_server_emission_at(netuid, before).await.unwrap(),
        "row_at_paid_at_minus_1": row.iter().map(|(u, w)| (u.get(), *w)).collect::<Vec<_>>(),
        "event_emissions": emitted,
        "row_shares": shares.iter().map(|(u, s)| (u.get(), *s)).collect::<Vec<_>>(),
        "credited_rao": credits.iter().map(|(h, r)| (h.to_string(), r.get())).collect::<Vec<_>>(),
        "settled_units": rows.iter().map(|(_, r)| (r.hotkey.to_string(), r.credited.get(),
            r.claim.units().get(), r.carried.units().get())).collect::<Vec<_>>(),
        "alpha_delta_vs_incentive": alpha.iter().map(|(h, d, i)| (h.to_string(), *d, *i)).collect::<Vec<_>>(),
    });
    println!("EVIDENCE {line}");
    let shares: Vec<(Hotkey, u64)> = credits.iter().map(|(h, r)| (*h, r.get())).collect();
    (shares, alpha)
}

#[tokio::test(flavor = "multi_thread")]
async fn credits_are_the_row_share_and_the_owner_hotkey_burns_on_itself() {
    // Issue 14 on a Null subnet shaped like SN46 at the switch (the state file of
    // `campaigns/switch-credits-20261202/localnet/do-setup.py`): the validator hotkey is the
    // subnet owner hotkey and the burn UID its own; m2 keeps alpha staked and earns dividends.
    let Some(e) = env("credits_are_the_row_share") else { return };
    if e.state["mode"] != "Null" {
        eprintln!("SKIPPED credits_are_the_row_share: not a Null subnet's state file");
        return;
    }
    let Some(db) = TestDb::new("credits_are_the_row_share").await else { return };
    let tempo = u64::from(
        LiveChain::connect_with(&e.url, e.pair("validator"), e.checks())
            .await
            .unwrap()
            .subnet(e.netuid())
            .await
            .unwrap()
            .tempo,
    );
    let epoch = Duration::from_secs(tempo.saturating_mul(13));
    let mut p = primary_for(&e, &db).await;
    let scale = claim_scale(&p.signer.chain, &e).await;
    tick(&mut p, &db).await.unwrap();
    let start = p.signer.source.latest_summary().await.unwrap().map_or(i64::MIN, |s| s.key);
    let ours = e.uid("validator");
    let burn = vec![(ours, 65_535)];
    assert_eq!(p.signer.chain.weights(e.netuid(), ours).await.unwrap(), burn, "self-burn landed");
    let mut batch = Vec::new();
    for (i, (name, owed)) in [("m1", 1_000u64), ("m2", 1_500)].iter().cycle().take(6).enumerate() {
        let seq = u64::try_from(i).unwrap() + 1;
        batch.push((
            Seq::new(seq),
            record(u128::from(seq), owed * scale, e.uid(name), e.hotkey(name)),
        ));
    }
    db.ledger.settle_batch(&batch, UnixMillis::new(common::NOW)).await.unwrap();
    run_epochs(&mut p, &db, 2, epoch * 3).await;
    // The epoch that closed the work: the first summary after the start (later ones may follow
    // before this look, with only dust left).
    let mut work = p.signer.source.latest_summary().await.unwrap().unwrap();
    while let Some(earlier) = before(&p, &work).await {
        if earlier.key <= start {
            break;
        }
        work = earlier;
    }
    let key = work.key;
    let limit = Instant::now();
    while p.signer.source.payout_rows(key).await.unwrap().is_empty() {
        assert!(limit.elapsed() < epoch * 2, "the work's epoch was not settled");
        if let Err(e) = tick(&mut p, &db).await {
            eprintln!("tick: {e}");
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    let (credits, alpha) = evidence(&p, &e, key).await;
    let rows = p.signer.source.payout_rows(key).await.unwrap();
    let settled_key = key;
    // Credited at the price the summary was signed with: the moving price times the quote.
    let summary = p.signer.source.summary_at(key).await.unwrap().unwrap();
    let price = sn46_types::epoch::EpochSummary::parse(&summary.bytes).unwrap().pool;
    for (hotkey, rao) in &credits {
        let (_, row) = rows.iter().find(|(_, r)| r.hotkey == *hotkey).unwrap();
        let units = sn46_payout::chain::value(*rao, price.units_per_alpha());
        assert_eq!(row.credited, units, "settled at the row's share");
        assert!(*rao > 0, "the row paid {hotkey}");
    }
    let (_, m2_delta, m2_incentive) = alpha[1];
    assert!(m2_delta > m2_incentive, "the staked miner's alpha change holds its dividend");
    let (_, _, ours_emitted) = alpha[2];
    assert!(ours_emitted > 0, "the chain kept the owner hotkey's self-weight (and burns it)");
    // The next close audits this settlement (`verify_previous`): its verdict must be ok.
    db.ledger
        .settle_batch(
            &[(Seq::new(20), record(20, 1_000 * scale, e.uid("m1"), e.hotkey("m1")))],
            UnixMillis::new(common::NOW),
        )
        .await
        .unwrap();
    run_epochs(&mut p, &db, 1, epoch * 2).await;
    // Every close after the paid epoch, the first of which checked its payout lines, is ok.
    let mut next = p.signer.source.latest_summary().await.unwrap().unwrap();
    assert!(next.key > settled_key, "a later epoch was closed");
    while next.key > settled_key {
        let verdict = p.signer.source.verdict(next.key, &next.hash).await.unwrap().unwrap();
        println!("VERDICT key {} ok {} reason {:?}", next.key, verdict.ok, verdict.reason);
        assert!(verdict.ok, "the audit of a close after the paid epoch is ok");
        next = before(&p, &next).await.unwrap();
    }
    // The watchdog: with the primary silent, it burns on our own UID near the end of an epoch.
    let dog = LiveChain::connect_with(&e.url, e.pair("validator"), e.checks()).await.unwrap();
    let validator = e.hotkey("validator");
    let start = Instant::now();
    let burned = loop {
        assert!(start.elapsed() < epoch * 4, "the watchdog never burned");
        let looked = sn46_signer::watchdog::watch(&dog, e.netuid(), ours, &validator);
        if let Ok(sn46_signer::watchdog::Watch::Burned { head, .. }) = looked.await {
            break head;
        }
        tokio::time::sleep(Duration::from_secs(6)).await;
    };
    println!("WATCHDOG burned at head {}", burned.get());
    assert_eq!(dog.weights(e.netuid(), ours).await.unwrap(), burn, "the watchdog's self-burn");
    db.finish().await;
}
