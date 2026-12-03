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
use sn46_epoch::store::Store;
use sn46_log::Level;
use sn46_log::sink::Logger;
use sn46_signer::audit::Auditor;
use sn46_signer::primary::{Faults, Primary};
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
        EpochConfig {
            network: Network::Local,
            netuid: self.netuid(),
            burn_uid: Uid::new(0),
            units_per_alpha: 1_000_000,
            validator: self.hotkey("validator"),
        }
    }
}

struct InProcess {
    store: Store,
    chain: LiveChain,
    config: EpochConfig,
}

impl Auditor for InProcess {
    async fn audit(&self, key: i64, force_fail: bool) -> Result<(), SignerError> {
        let signer = signer_key().public_key();
        let mut outcome =
            audit_epoch(&self.store, &self.chain, &self.config, key, &signer).await.unwrap();
        if force_fail {
            outcome = Outcome::Fail { why: "forced", detail: "forced".into() };
        }
        let hash = self.store.summary_at(key).await.unwrap().unwrap().hash;
        record_verdict(&self.store, &auditor_key(), Subject { key, hash }, &outcome, 1)
            .await
            .unwrap();
        Ok(())
    }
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
        held: charge(2_000),
        priced: charge(1_500),
        charged: charge(1_500),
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

/// Ticks until `boundaries` more epoch boundaries have passed (bounded by `limit`).
async fn run_epochs(p: &mut Primary<LiveChain, InProcess>, boundaries: u32, limit: Duration) {
    let netuid = p.signer.config.netuid;
    let start = Instant::now();
    let mut seen = p.signer.chain.subnet(netuid).await.unwrap().last_epoch_block;
    let mut passed = 0;
    while passed < boundaries {
        assert!(start.elapsed() < limit, "the chain did not reach {boundaries} boundaries in time");
        if let Err(e) = p.tick().await {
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
    p: &mut Primary<LiveChain, InProcess>,
    limit: Duration,
    done: impl Fn(&Primary<LiveChain, InProcess>) -> bool,
) -> bool {
    let start = Instant::now();
    while !done(p) && start.elapsed() < limit {
        if let Err(e) = p.tick().await {
            eprintln!("tick: {e}");
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    done(p)
}

#[tokio::test(flavor = "multi_thread")]
async fn work_is_paid_by_the_next_epochs_row_and_a_forced_audit_failure_burns() {
    let Some(e) = env("work_is_paid_by_the_next_epochs_row") else { return };
    let Some(db) = TestDb::new("work_is_paid_by_the_next_epochs_row").await else { return };
    let chain = LiveChain::connect_with(&e.url, e.pair("validator"), e.checks()).await.unwrap();
    let tempo = u64::from(chain.subnet(e.netuid()).await.unwrap().tempo);
    let epoch = Duration::from_secs(tempo.saturating_mul(13));
    let auditor = InProcess {
        store: db.audit_store.clone(),
        chain: LiveChain::connect_with(&e.url, e.pair("validator"), e.checks()).await.unwrap(),
        config: e.config(),
    };
    let signer = Signer {
        ledger: db.val_ledger.clone(),
        store: db.store.clone(),
        chain,
        config: e.config(),
        key: signer_key(),
        auditor: auditor_key().public_key(),
        hotkey: e.hotkey("validator"),
    };
    let (log, _w) = Logger::start(std::io::stdout(), Level::Info, 1_000).unwrap();
    let mut p = Primary::new(signer, auditor, Faults::default(), log);
    p.tick().await.unwrap();
    let (m1, m1_hot) = (e.uid("m1"), e.hotkey("m1"));
    let batch: Vec<_> = (0..3u64)
        .map(|i| (Seq::new(i + 1), record(u128::from(i) + 1, 1_000, m1, m1_hot)))
        .collect();
    db.ledger.settle_batch(&batch, UnixMillis::new(common::NOW)).await.unwrap();
    // Boundary 1 closes the work; boundary 2 pays it and settles.
    run_epochs(&mut p, 2, epoch * 3).await;
    // The boundary that pays is seen by the loop above, maybe before a tick acted on it.
    let paid = tick_until(&mut p, epoch * 2, |p| p.last_settlement().is_some()).await;
    assert!(paid, "the paid epoch was settled");
    let settled = p.last_settlement().expect("the paid epoch was settled");
    let line = settled.lines.iter().find(|l| l.hotkey == m1_hot).expect("the miner's line");
    println!("settled: claim {:?} credited {:?}", line.carried.claim, line.credited);
    assert!(line.credited.get() > 0, "the chain paid the miner: {line:?}");
    // A forced audit failure: the next row is burn and the claim is carried.
    p.faults.force_fail_audit = true;
    db.ledger
        .settle_batch(
            &[(Seq::new(10), record(10, 1_000, m1, m1_hot))],
            UnixMillis::new(common::NOW),
        )
        .await
        .unwrap();
    run_epochs(&mut p, 2, epoch * 3).await;
    let ours =
        p.signer.chain.metagraph(e.netuid()).await.unwrap().uid_of(&e.hotkey("validator")).unwrap();
    let stored = p.signer.chain.weights(e.netuid(), ours).await.unwrap();
    println!("stored after the forced failure: {stored:?}");
    assert_eq!(stored, vec![(Uid::new(0), 65_535)], "the burn row is stored");
    db.finish().await;
}
