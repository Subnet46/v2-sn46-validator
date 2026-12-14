//! A fresh, migrated ledger database per test on the throwaway Postgres of the ledger's
//! `scripts/test-pg.sh`, read and written as control's ledger endpoint does (the role
//! `sn46_feed`, ADR 0026), a fake chain with a burn UID, our validator and one miner, and a close
//! made the way the signer makes one. Without `SN46_LEDGER_TEST_URL` (an admin URL) every
//! database test prints SKIPPED and passes.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::disallowed_macros,
    clippy::arithmetic_side_effects
)]

use std::sync::atomic::{AtomicU32, Ordering};

use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use sn46_chain::fake::{FakeChain, FakeSubnet};
use sn46_chain::{Neuron, Runtime, SubnetParams};
use sn46_epoch::boundary::record_boundary;
use sn46_epoch::close::{Closing, EpochConfig, gather};
use sn46_epoch::source::{EpochSource, StoredSummary};
use sn46_epoch::store::{PgSource, Store};
use sn46_epoch::view::PoolPrice;
use sn46_epoch::{epoch_between, key_of};
use sn46_hop::crypto::SigningKey;
use sn46_hop::signed::{sign_summary, summary_hash};
use sn46_payout::summary::build_summary;
use sn46_types::epoch::ConsensusMode;
use sn46_types::ids::{
    AttemptNo, Block, Coldkey, CustomerId, EpochId, Hotkey, KeyId, Model, Netuid, Network, Payee,
    Provider, RateVersion, RequestId, RouterInstance, SlotId, SlotNo, Uid, UnixMillis,
};
use sn46_types::money::Funding;
use sn46_types::outcome::Served;
use sn46_types::record::{HedgeRole, LeasePart, Seq, SettlementFields, SettlementRecord};
use sn46_types::request::Caller;
use sn46_types::units::{Amount, TokenCounts, Tokens, Units};

static NEXT: AtomicU32 = AtomicU32::new(0);
pub const NETUID: Netuid = Netuid::new(9);
pub const NOW: u64 = 1_800_000_000_000;
pub const MINER: [u8; 32] = [7; 32];
/// The fake's moving alpha price (I96F32 bits, just over 0.01 TAO) and the TAO quote in cents:
/// together `UNITS_PER_ALPHA`, the price every expectation here was written at.
pub const MOVING_PRICE_BITS: u128 = 42_949_673;
pub const TAO_CENTS: u64 = 1;
pub const UNITS_PER_ALPHA: u64 = 1_000_000;
pub const RATES: &str = r#"version = 1
model = "deepseek-ai/DeepSeek-V4.1-Flash-1017"
price = { prompt = 3300, cached = 66, completion = 13200 }
payout = { prompt = 1, cached = 0, completion = 0 }
"#;

pub struct TestDb {
    /// As the database owner: fills the ledger like routers do.
    pub ledger: sn46_ledger::Ledger,
    /// As control's ledger endpoint, the role `sn46_feed`: what the signer and the auditor read
    /// and write goes through it.
    pub store: Store,
    pub url: String,
    feed_url: String,
    admin: String,
    name: String,
}

impl TestDb {
    pub async fn new(test: &str) -> Option<Self> {
        let Ok(admin) = std::env::var("SN46_LEDGER_TEST_URL") else {
            eprintln!("SKIPPED {test}: SN46_LEDGER_TEST_URL is not set");
            return None;
        };
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        let name =
            format!("v_{}_{}_{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed), nanos);
        let mut conn = AsyncPgConnection::establish(&admin).await.unwrap();
        diesel::sql_query(format!("CREATE DATABASE {name}")).execute(&mut conn).await.unwrap();
        let (base, _) = admin.rsplit_once('/').unwrap();
        let url = format!("{base}/{name}");
        sn46_ledger::db::migrate(&url).await.unwrap();
        let ledger = sn46_ledger::Ledger::connect(&url, 8).unwrap();
        // With the endpoint's grants and no others, so a missing grant fails here as there.
        let feed_url = format!("{url}?options=-c%20role%3Dsn46_feed");
        let store = Store::connect(&feed_url, 4).unwrap();
        let db = Self { ledger, store, url, feed_url, admin, name };
        db.sql(&format!(
            "INSERT INTO ledger.rate_cards VALUES (1, convert_to('{}', 'UTF8'), 0)",
            RATES.replace('\'', "''")
        ))
        .await
        .unwrap();
        db.sql("INSERT INTO ledger.customers VALUES (1, 1, 'prepaid', 0)").await.unwrap();
        db.sql("INSERT INTO ledger.wallets (customer, pot, cash) VALUES (1, 1, 100000000000)")
            .await
            .unwrap();
        Some(db)
    }

    pub async fn sql(&self, statement: &str) -> Result<usize, diesel::result::Error> {
        let mut conn = AsyncPgConnection::establish(&self.url).await.unwrap();
        diesel::sql_query(statement).execute(&mut conn).await
    }

    /// Settles `owed` units owed to the miner for each request id.
    pub async fn settle(&self, first_seq: u64, requests: &[(u128, u64)]) {
        let batch: Vec<(Seq, SettlementRecord)> = requests
            .iter()
            .enumerate()
            .map(|(i, (request, owed))| (Seq::new(first_seq + i as u64), record(*request, *owed)))
            .collect();
        self.ledger.settle_batch(&batch, UnixMillis::new(NOW)).await.unwrap();
    }

    /// The ledger as our validator sees it through the endpoint.
    pub fn source(&self) -> PgSource {
        self.store.source(Hotkey::from_public_key(VALIDATOR))
    }

    /// Control's boundary job: the watermark of the epoch `key` and its work set, recorded once.
    pub async fn boundary(&self, key: i64) {
        let mut feed = AsyncPgConnection::establish(&self.feed_url).await.unwrap();
        record_boundary(&mut feed, key, NOW).await.unwrap();
    }

    pub async fn finish(self) {
        drop(self.store);
        drop(self.ledger);
        let mut conn = AsyncPgConnection::establish(&self.admin).await.unwrap();
        let _ = diesel::sql_query(format!("DROP DATABASE {} WITH (FORCE)", self.name))
            .execute(&mut conn)
            .await;
    }
}

/// A miner's completed answer of `owed` prompt tokens, `owed` units owed to UID 5.
pub fn record(request: u128, owed: u64) -> SettlementRecord {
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
        payee: Payee::Uid(Uid::new(5)),
        slot: Some(SlotId { hotkey: Hotkey::from_public_key(MINER), no: SlotNo::new(1).unwrap() }),
        group: 0,
        provider: Provider::DeepInfra,
        model: Model::DeepSeekV41Flash,
        rate_version: RateVersion::new(1),
        ttft_ms: 300,
        tokens_per_sec: 80,
        hedge: HedgeRole::None,
        speed: None,
        recovered: false,
        at: UnixMillis::new(NOW),
    })
    .unwrap()
}

fn neuron(uid: u16, hotkey: [u8; 32], coldkey: [u8; 32], stake: u64, permit: bool) -> Neuron {
    Neuron {
        uid: Uid::new(uid),
        hotkey: Hotkey::from_public_key(hotkey),
        coldkey: Coldkey::from_public_key(coldkey),
        validator_permit: permit,
        stake_rao: stake,
    }
}

/// UID 0 the owner's (the burn UID), UID 1 our validator (stake leader), UID 5 the miner.
pub fn chain(mode: ConsensusMode, commit_reveal: bool) -> FakeChain {
    chain_with(mode, commit_reveal, None)
}

/// The same under null consensus with UID 2, another validator with a permit and less stake
/// than ours until a test gives it more.
pub fn chain_with_a_rival() -> FakeChain {
    chain_with(ConsensusMode::Null, false, Some(neuron(2, [12; 32], [13; 32], 1, true)))
}

fn chain_with(mode: ConsensusMode, commit_reveal: bool, rival: Option<Neuron>) -> FakeChain {
    let fake = FakeChain::new(FakeSubnet {
        runtime: Runtime { spec_version: 497 },
        params: SubnetParams {
            netuid: NETUID,
            tempo: 40,
            mode,
            commit_reveal,
            weights_rate_limit: 5,
            activity_cutoff_blocks: sn46_chain::activity_cutoff_blocks(13_889, 40),
            last_epoch_block: Block::new(1_000),
            reveal_period_epochs: 1,
            version_key: 0,
        },
        owner_coldkey: Coldkey::from_public_key([1; 32]),
        neurons: [
            Some(neuron(0, [10; 32], [1; 32], 0, false)),
            Some(neuron(1, VALIDATOR, [11; 32], 1_000_000, true)),
            rival,
            Some(neuron(5, MINER, [15; 32], 0, false)),
        ]
        .into_iter()
        .flatten()
        .collect(),
        emission_per_block: 1_000_000_000,
    });
    fake.set_moving_price(MOVING_PRICE_BITS);
    assert_eq!(
        sn46_epoch::view::units_per_alpha_from(MOVING_PRICE_BITS, TAO_CENTS),
        Some(UNITS_PER_ALPHA)
    );
    fake
}

/// A fresh close's price, as the signer's quote gives it.
pub const PRICE: PoolPrice = PoolPrice::TaoUsdCents(TAO_CENTS);

/// The signer's quote: the test cents, never asked for over the network.
pub fn quote() -> sn46_audit::price::QuoteCache {
    sn46_audit::price::QuoteCache::new(None, Some(TAO_CENTS))
}

/// What the auditor expects: the signer's key and the same quote the signer was given.
pub fn expected(signer: &sn46_types::trust::PublicKey) -> sn46_audit::Expected<'_> {
    sn46_audit::Expected { signer, tao_usd_cents: Some(TAO_CENTS) }
}

pub const VALIDATOR: [u8; 32] = [2; 32];

pub fn config() -> EpochConfig {
    EpochConfig {
        network: Network::Local,
        netuid: NETUID,
        burn_uid: Uid::new(0),
        validator: Hotkey::from_public_key(VALIDATOR),
    }
}

pub fn signer_key() -> SigningKey {
    SigningKey::from_seed(&[42; 32]).unwrap()
}

pub fn auditor_key() -> SigningKey {
    SigningKey::from_seed(&[43; 32]).unwrap()
}

/// The claim epoch that ended at the fake's last epoch block.
pub async fn last_epoch(fake: &FakeChain) -> EpochId {
    use sn46_chain::ChainClient;
    let client = fake.client(Hotkey::from_public_key(VALIDATOR));
    let end = client.subnet(NETUID).await.unwrap().last_epoch_block;
    let previous = client.last_epoch_at(NETUID, Block::new(end.get() - 1)).await.unwrap();
    epoch_between(Network::Local, NETUID, previous, end).unwrap()
}

/// Closes `claim` the way the signer does: the boundary's watermark, facts, summary, signature,
/// store.
pub async fn close_like_the_signer(db: &TestDb, fake: &FakeChain, claim: EpochId) -> StoredSummary {
    let client = fake.client(Hotkey::from_public_key(VALIDATOR));
    let key = key_of(&claim).unwrap();
    db.boundary(key).await;
    let source = db.source();
    let watermark = source.watermark_at(key).await.unwrap().unwrap();
    let closing = Closing { claim, watermark, price: PRICE };
    let facts = gather(&source, &client, &config(), closing).await.unwrap();
    let built = build_summary(&facts.context(), facts.miners.clone()).unwrap();
    let stored = StoredSummary {
        key,
        hash: summary_hash(&built.summary),
        previous: facts.predecessor(),
        bytes: built.summary.to_bytes(),
        signature: sign_summary(&signer_key(), &built.summary).to_vec(),
    };
    source.store_summary(&stored).await.unwrap()
}
