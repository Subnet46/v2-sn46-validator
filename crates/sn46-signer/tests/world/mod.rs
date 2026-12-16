//! The signer's world for a test: the fake chain and a ledger, in memory ([`Mem`]: an
//! `sn46_epoch::mem::MemLedger`, no database), behind control's endpoint in process ([`Http`]:
//! the signer and the auditor each with `HttpSource` and their own bound key) or in Postgres;
//! control's boundary job, played before every tick; a ledger that can be made to fail; and the
//! auditor in process.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::disallowed_macros,
    clippy::arithmetic_side_effects
)]

#[path = "../../../sn46-audit/tests/common/mod.rs"]
pub mod common;
#[path = "../../../sn46-endpoint/tests/server/mod.rs"]
pub mod server;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use common::{MINER, NETUID, VALIDATOR, auditor_key, signer_key};
use sn46_audit::price::QuoteCache;
use sn46_audit::{Expected, Outcome, Subject, audit_epoch, record_verdict};
use sn46_chain::ChainClient;
use sn46_chain::fake::{FakeChain, FakeClient};
use sn46_endpoint::{HttpSource, KeyRole};
use sn46_epoch::EpochError;
use sn46_epoch::close::EpochConfig;
use sn46_epoch::inputs::Work;
use sn46_epoch::mem::{MemLedger, MemSource};
use sn46_epoch::source::{
    Commit, Earlier, EpochSource, PayoutLines, PayoutRow, StoredSummary, Verdict, Watermark,
};
use sn46_log::Level;
use sn46_log::sink::Logger;
use sn46_signer::cycle::audit::Auditor;
use sn46_signer::cycle::report::TickReport;
use sn46_signer::cycle::{Faults, Primary};
use sn46_signer::{Signer, SignerError};
use sn46_types::epoch::{ConsensusMode, EpochSummary};
use sn46_types::ids::{EpochId, Hotkey, Model, Provider, RateVersion, Uid};
use sn46_types::units::{Owed, RateCard, TokenCounts, Tokens, Units};

/// What a test needs of a ledger besides a validator's view of it: what routers and control's
/// boundary job write.
#[allow(async_fn_in_trait)]
pub trait Ledger {
    type Source: EpochSource + Clone + Send + Sync + 'static;
    /// Settles `owed` units owed to the miner for each request id, in order.
    async fn settle(&self, requests: &[(u128, u64)]);
    /// Records the watermark of the epoch `key` at the journal's end, once, as the boundary job
    /// does.
    async fn boundary(&self, key: i64);
    /// The ledger as our validator sees it.
    fn source(&self) -> Self::Source;
    /// The ledger as our validator's auditor sees it.
    fn auditor_source(&self) -> Self::Source {
        self.source()
    }
}

/// The ledger in memory.
#[derive(Debug, Clone)]
pub struct Mem(pub MemLedger);

impl Ledger for Mem {
    type Source = MemSource;

    async fn settle(&self, requests: &[(u128, u64)]) {
        for (_, owed) in requests {
            self.0.settle(work(*owed));
        }
    }

    async fn boundary(&self, key: i64) {
        self.0.record_watermark(key).unwrap();
    }

    fn source(&self) -> MemSource {
        self.0.source(Hotkey::from_public_key(VALIDATOR))
    }
}

/// The ledger in memory behind control's endpoint: read and written over HTTP, the signer with
/// its bound key and the auditor with its own.
pub struct Http {
    mem: Mem,
    pub control: server::Server,
}

impl Http {
    /// The ledger itself, read past the endpoint (as control's own tools would).
    pub fn direct(&self) -> MemSource {
        self.mem.source()
    }

    fn as_role(&self, role: KeyRole) -> HttpSource {
        let key = if role == KeyRole::Signer { signer_key() } else { auditor_key() };
        let validator = Hotkey::from_public_key(VALIDATOR);
        HttpSource::new(&self.control.url(), validator, role, key).unwrap().with_limits(
            sn46_endpoint::Limits {
                small: std::time::Duration::from_secs(2),
                large: std::time::Duration::from_secs(2),
                attempts: 2,
                pause: std::time::Duration::from_millis(5),
            },
        )
    }
}

impl Ledger for Http {
    type Source = HttpSource;

    async fn settle(&self, requests: &[(u128, u64)]) {
        self.mem.settle(requests).await;
    }

    async fn boundary(&self, key: i64) {
        self.control.boundary(key);
    }

    fn source(&self) -> HttpSource {
        self.as_role(KeyRole::Signer)
    }

    fn auditor_source(&self) -> HttpSource {
        self.as_role(KeyRole::Auditor)
    }
}

/// The ledger in a fresh Postgres database, read and written as control's endpoint does.
pub struct Pg {
    db: common::TestDb,
    /// The router sequence of the next settlement.
    next_seq: AtomicU64,
}

impl Ledger for Pg {
    type Source = sn46_epoch::store::PgSource;

    async fn settle(&self, requests: &[(u128, u64)]) {
        let first = self.next_seq.fetch_add(requests.len() as u64, Ordering::Relaxed);
        self.db.settle(first, requests).await;
    }

    async fn boundary(&self, key: i64) {
        self.db.boundary(key).await;
    }

    fn source(&self) -> Self::Source {
        self.db.source()
    }
}

/// A miner's completed answer of `owed` prompt tokens on the test card, which pays one unit a
/// prompt token: `owed` units owed to UID 5.
pub fn work(owed: u64) -> Work {
    Work {
        hotkey: Hotkey::from_public_key(MINER),
        uid: Uid::new(5),
        model: Model::DeepSeekV41Flash,
        rate: RateVersion::new(1),
        tokens: Tokens::new(TokenCounts { prompt: owed, cached: 0, completion: 0, reasoning: 0 })
            .unwrap(),
        owed: Owed::new(Units::new(owed)),
        provider: Provider::DeepInfra,
        speed: None,
        pays: true,
        expected_cached: 0,
    }
}

/// A validator's view of the ledger that fails on demand: every call while `down`, the write of
/// payout lines while `no_payouts`, the mark that a journalled commit landed while `no_landing`,
/// the read of the commit journal while `no_journal`.
#[derive(Debug, Clone)]
pub struct Faulty<S> {
    inner: S,
    down: Arc<AtomicBool>,
    no_payouts: Arc<AtomicBool>,
    no_landing: Arc<AtomicBool>,
    no_journal: Arc<AtomicBool>,
    /// Our row on chain at each read of the latest summary refused while `down`.
    chain: FakeClient,
    rows_at_refusals: Rows,
}

/// Rows as `Weights` stored them, one per moment looked at.
type Rows = Arc<std::sync::Mutex<Vec<Vec<(Uid, u16)>>>>;

impl<S> Faulty<S> {
    fn up(&self) -> Result<&S, EpochError> {
        if self.down.load(Ordering::Acquire) {
            return Err(EpochError::Ledger("the test ledger is down".into()));
        }
        Ok(&self.inner)
    }
}

impl<S: EpochSource> EpochSource for Faulty<S> {
    async fn watermark_at(&self, key: i64) -> Result<Option<Watermark>, EpochError> {
        self.up()?.watermark_at(key).await
    }
    async fn start(&self, key: i64) -> Result<Option<Earlier>, EpochError> {
        self.up()?.start(key).await
    }
    async fn work(&self, from_seq: u64, to_seq: u64) -> Result<Vec<Work>, EpochError> {
        self.up()?.work(from_seq, to_seq).await
    }
    async fn rate_cards(&self, versions: &[RateVersion]) -> Result<Vec<RateCard>, EpochError> {
        self.up()?.rate_cards(versions).await
    }
    async fn store_summary(&self, summary: &StoredSummary) -> Result<StoredSummary, EpochError> {
        self.up()?.store_summary(summary).await
    }
    async fn summary_at(&self, key: i64) -> Result<Option<StoredSummary>, EpochError> {
        self.up()?.summary_at(key).await
    }
    async fn latest_summary(&self) -> Result<Option<StoredSummary>, EpochError> {
        if self.down.load(Ordering::Acquire) {
            let row = self.chain.weights(NETUID, Uid::new(1)).await.unwrap_or_default();
            self.rows_at_refusals.lock().unwrap().push(row);
        }
        self.up()?.latest_summary().await
    }
    async fn insert_verdict(&self, verdict: &Verdict, now_ms: u64) -> Result<Verdict, EpochError> {
        self.up()?.insert_verdict(verdict, now_ms).await
    }
    async fn verdict(&self, key: i64, hash: &[u8; 32]) -> Result<Option<Verdict>, EpochError> {
        self.up()?.verdict(key, hash).await
    }
    async fn store_payouts(
        &self,
        key: i64,
        summary_hash: &[u8; 32],
        rows: &[PayoutRow],
    ) -> Result<PayoutLines, EpochError> {
        if self.no_payouts.load(Ordering::Acquire) {
            return Err(EpochError::Ledger("the test ledger refuses payout lines".into()));
        }
        self.up()?.store_payouts(key, summary_hash, rows).await
    }
    async fn payout_rows(&self, key: i64) -> Result<PayoutLines, EpochError> {
        self.up()?.payout_rows(key).await
    }
    async fn record_commit(&self, commit: &Commit) -> Result<Commit, EpochError> {
        self.up()?.record_commit(commit).await
    }
    async fn commit_landed(&self, key: i64, block: u64) -> Result<Option<Commit>, EpochError> {
        if self.no_landing.load(Ordering::Acquire) {
            return Err(EpochError::Ledger("the test ledger takes no landed mark".into()));
        }
        self.up()?.commit_landed(key, block).await
    }
    async fn commit_at(&self, key: i64) -> Result<Option<Commit>, EpochError> {
        if self.no_journal.load(Ordering::Acquire) {
            return Err(EpochError::Ledger("the test ledger's commit journal is away".into()));
        }
        self.up()?.commit_at(key).await
    }
}

/// The auditor in process, with its own view of the ledger, its own key and its own quote.
pub struct InProcess<S> {
    pub source: S,
    pub chain: FakeClient,
    pub config: EpochConfig,
    /// The auditor's TAO/USD quote; `None`: it got none.
    pub tao_usd_cents: Option<u64>,
}

impl<S: EpochSource + Send + Sync> Auditor for InProcess<S> {
    async fn audit(&self, key: i64, force_fail: bool) -> Result<(), SignerError> {
        let signer = signer_key().public_key();
        let expected = Expected { signer: &signer, tao_usd_cents: self.tao_usd_cents };
        let mut outcome =
            audit_epoch(&self.source, &self.chain, &self.config, key, expected).await.unwrap();
        if force_fail {
            outcome = Outcome::Fail { why: "forced", detail: "forced".into() };
        }
        let hash = self.source.summary_at(key).await.unwrap().unwrap().hash;
        // Each audit is later than the one before: a verdict replaces only an older one.
        static AT_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let at_ms = AT_MS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        record_verdict(&self.source, &auditor_key(), Subject { key, hash }, &outcome, at_ms)
            .await
            .unwrap();
        Ok(())
    }
}

/// The source the signer under test reads and the primary built on it.
pub type Source<L> = Faulty<<L as Ledger>::Source>;
pub type TestPrimary<L, A = InProcess<<L as Ledger>::Source>> = Primary<FakeClient, Source<L>, A>;

/// One fake chain and one ledger, shared by every signer a test starts.
pub struct World<L: Ledger> {
    pub fake: FakeChain,
    pub ledger: L,
    down: Arc<AtomicBool>,
    no_payouts: Arc<AtomicBool>,
    no_landing: Arc<AtomicBool>,
    no_journal: Arc<AtomicBool>,
    rows_at_refusals: Rows,
    /// What every primary of this world logs.
    log: Arc<Logger>,
    lines: Lines,
}

/// The log's lines as written.
#[derive(Clone, Default)]
struct Lines(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Lines {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl World<Mem> {
    /// The fake chain of the tests under null consensus (mode B) and an empty ledger in memory.
    pub fn mem() -> Self {
        Self::mem_on(common::chain(ConsensusMode::Null, false))
    }

    pub fn mem_on(fake: FakeChain) -> Self {
        let ledger = MemLedger::default();
        assert!(ledger.load_card(1, common::RATES.as_bytes()));
        Self::new(fake, Mem(ledger))
    }
}

impl World<Http> {
    /// The fake chain of the tests under null consensus and an empty ledger behind control's
    /// endpoint, our validator's two keys bound.
    pub async fn http() -> Self {
        Self::http_on(common::chain(ConsensusMode::Null, false)).await
    }

    pub async fn http_on(fake: FakeChain) -> Self {
        let ledger = MemLedger::default();
        let control = server::Server::start(ledger.clone()).await;
        control.load_card(1, common::RATES.as_bytes());
        let validator = Hotkey::from_public_key(VALIDATOR);
        control.bound(validator, signer_key().public_key(), auditor_key().public_key());
        Self::new(fake, Http { mem: Mem(ledger), control })
    }
}

impl World<Http> {
    /// The ledger itself, written past the endpoint (as the ledger's migration seeded it).
    pub fn memory(&self) -> &MemLedger {
        &self.ledger.mem.0
    }
}

impl World<Pg> {
    /// The same on a fresh database; `None` (the test prints SKIPPED) without a test Postgres.
    pub async fn pg(test: &str) -> Option<Self> {
        let db = common::TestDb::new(test).await?;
        let fake = common::chain(ConsensusMode::Null, false);
        Some(Self::new(fake, Pg { db, next_seq: AtomicU64::new(1) }))
    }

    /// Drops the database.
    pub async fn finish(self) {
        self.ledger.db.finish().await;
    }
}

impl<L: Ledger> World<L> {
    pub fn new(fake: FakeChain, ledger: L) -> Self {
        let off = || Arc::new(AtomicBool::new(false));
        let lines = Lines::default();
        let (log, _writer) = Logger::start(lines.clone(), Level::Info, 1_000).unwrap();
        Self {
            log,
            lines,
            fake,
            ledger,
            down: off(),
            no_payouts: off(),
            no_landing: off(),
            no_journal: off(),
            rows_at_refusals: Rows::default(),
        }
    }

    /// Our validator's chain client.
    pub fn ours(&self) -> FakeClient {
        self.fake.client(Hotkey::from_public_key(VALIDATOR))
    }

    /// The ledger stops answering, or answers again.
    pub fn ledger_down(&self, down: bool) {
        self.down.store(down, Ordering::Release);
    }

    /// The ledger refuses payout lines, or takes them again.
    pub fn refuse_payouts(&self, refuse: bool) {
        self.no_payouts.store(refuse, Ordering::Release);
    }

    /// The ledger takes no mark that a journalled commit landed, or takes it again.
    pub fn refuse_landed_marks(&self, refuse: bool) {
        self.no_landing.store(refuse, Ordering::Release);
    }

    /// The commit journal cannot be read, or can again.
    pub fn hide_journal(&self, hide: bool) {
        self.no_journal.store(hide, Ordering::Release);
    }

    pub fn source(&self) -> Source<L> {
        Faulty {
            inner: self.ledger.source(),
            down: self.down.clone(),
            no_payouts: self.no_payouts.clone(),
            no_landing: self.no_landing.clone(),
            no_journal: self.no_journal.clone(),
            chain: self.ours(),
            rows_at_refusals: self.rows_at_refusals.clone(),
        }
    }

    /// Our row on chain at each read of the latest summary the ledger refused while down.
    pub fn rows_at_refusals(&self) -> Vec<Vec<(Uid, u16)>> {
        self.rows_at_refusals.lock().unwrap().clone()
    }

    pub fn signer(&self, config: EpochConfig) -> Signer<FakeClient, Source<L>> {
        Signer {
            source: self.source(),
            chain: self.ours(),
            config,
            key: signer_key(),
            auditor: auditor_key().public_key(),
            hotkey: Hotkey::from_public_key(VALIDATOR),
        }
    }

    /// The auditor in process, reading the ledger itself (never through the signer's faults).
    pub fn auditor(&self) -> InProcess<L::Source> {
        InProcess {
            source: self.ledger.auditor_source(),
            chain: self.ours(),
            config: common::config(),
            tao_usd_cents: Some(common::TAO_CENTS),
        }
    }

    pub fn primary(&self, faults: Faults) -> TestPrimary<L> {
        self.primary_with(faults, common::config())
    }

    pub fn primary_with(&self, faults: Faults, config: EpochConfig) -> TestPrimary<L> {
        self.primary_audited_by(InProcess { config, ..self.auditor() }, faults, config)
    }

    pub fn primary_audited_by<A: Auditor>(
        &self,
        auditor: A,
        faults: Faults,
        config: EpochConfig,
    ) -> TestPrimary<L, A> {
        Primary::new(self.signer(config), auditor, faults, common::quote(), self.log.clone())
    }

    /// Everything logged so far. The log is written by its own thread: `mark` (an event logged
    /// nowhere else in the test, whose line holds `needle`) is logged and waited for, so every
    /// line before it is in.
    pub fn logged(&self, mark: &impl sn46_log::Event, needle: &str) -> String {
        self.log.log(sn46_types::ids::UnixMillis::new(1), mark);
        for _ in 0..2_000 {
            let text = String::from_utf8(self.lines.0.lock().unwrap().clone()).unwrap();
            if text.contains(needle) {
                return text;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        panic!("the mark was never written");
    }

    /// Control's boundary job: the watermark of the epoch that last ended, recorded once.
    pub async fn boundary(&self) {
        let Ok(params) = self.ours().subnet(NETUID).await else { return };
        if !self.down.load(Ordering::Acquire) {
            self.ledger.boundary(i64::try_from(params.last_epoch_block.get()).unwrap()).await;
        }
    }

    /// One tick of `p`, the boundary job before it: its first failure, if any.
    pub async fn tick<A: Auditor>(&self, p: &mut TestPrimary<L, A>) -> Result<(), SignerError> {
        first_failure(&self.report(p).await)
    }

    /// One tick of `p`, the boundary job before it: what every operation did.
    pub async fn report<A: Auditor>(&self, p: &mut TestPrimary<L, A>) -> TickReport {
        self.boundary().await;
        p.tick().await
    }

    /// To the next boundary, ticking there; then through the rate limit, ticking.
    pub async fn next_epoch<A: Auditor>(&self, p: &mut TestPrimary<L, A>) {
        self.fake.advance(self.fake.blocks_to_epoch());
        self.tick(p).await.unwrap();
        self.fake.advance(6);
        self.tick(p).await.unwrap();
        self.fake.advance(6);
        self.tick(p).await.unwrap();
    }

    /// Whether the epoch `key` has its payout lines.
    pub async fn settled(&self, key: i64) -> bool {
        !self.ledger.source().payout_rows(key).await.unwrap().is_empty()
    }

    /// The claim epoch of the latest stored summary.
    pub async fn latest_epoch(&self) -> EpochId {
        let latest = self.ledger.source().latest_summary().await.unwrap().unwrap();
        EpochSummary::parse(&latest.bytes).unwrap().claim_epoch
    }

    /// The key of the latest stored summary.
    pub async fn latest_key(&self) -> i64 {
        sn46_epoch::key_of(&self.latest_epoch().await).unwrap()
    }

    /// Our row as the chain stores it.
    pub async fn our_row(&self) -> Vec<(Uid, u16)> {
        self.ours().weights(NETUID, Uid::new(1)).await.unwrap()
    }

    /// Whether our stored row pays the miner's UID.
    pub async fn pays_the_miner(&self) -> bool {
        self.our_row().await.iter().any(|(uid, w)| *uid == Uid::new(5) && *w > 0)
    }
}

/// The error of the first operation of a tick that failed, if one did.
pub fn first_failure(report: &TickReport) -> Result<(), SignerError> {
    report.failures().next().map_or(Ok(()), |(_, _, failure)| Err(failure.error.clone()))
}

/// The all-burn row on UID 0 as `Weights` stores it.
pub fn burn_row() -> Vec<(Uid, u16)> {
    vec![(Uid::new(0), 65_535)]
}

/// A quote cache with no source and no fallback: every ask fails.
pub fn no_quote() -> QuoteCache {
    QuoteCache::new(None, None)
}
