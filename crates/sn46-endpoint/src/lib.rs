//! The ledger endpoint's client (ADR 0026). The signer and the auditor read the ledger and write
//! their own records through control (`/v1/ledger/...`), never with a database login:
//! [`HttpSource`] is [`EpochSource`] over HTTPS. Every request is the wire's
//! ([`sn46_epoch::feed::wire`]) and is signed by the process's own ed25519 key, the signer's or
//! the auditor's, which the signer binds to the validator hotkey at its start ([`bind`]).
//!
//! Every call has a deadline and a bound on the answer it reads. Every call may be sent twice:
//! control stores a write once and answers with what is stored. A call control did not answer is
//! made once more; one it refused, or answered past the rate, is not. What is trusted is TLS, and
//! for work the SHA-256 each work set is recorded with.
#![forbid(unsafe_code)]

pub mod bind;
mod error;
pub mod keys;

use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use sn46_epoch::EpochError;
use sn46_epoch::feed::wire::{self, Answer, Request, WORK_BYTES_MAX, WORK_SETS_MAX};
use sn46_epoch::feed::{WORK_HEADER_LEN, WORK_ROW_LEN, WORK_ROWS_MAX, WorkSet, tile};
use sn46_epoch::inputs::Work;
use sn46_epoch::rates::{RATE_FILE_BYTES_MAX, Reading, parse_rate_file};
use sn46_epoch::source::{
    Commit, Earlier, EpochSource, PayoutLines, PayoutRow, RATE_CARDS_CITED_MAX, StoredSummary,
    Verdict, Watermark,
};
use sn46_hop::crypto::SigningKey;
use sn46_hop::http::hex;
use sn46_types::epoch::{SUMMARY_BYTES_MAX, SUMMARY_LINES_MAX};
use sn46_types::ids::{Hotkey, RateVersion};
use sn46_types::units::RateCard;

pub use self::error::{EndpointError, Outage};

/// The validator's hotkey (ss58).
pub const HEADER_VALIDATOR: &str = "x-sn46-validator";
/// Which bound key signed: `signer` or `auditor`.
pub const HEADER_KEY: &str = "x-sn46-key";
/// When the request was signed, in Unix milliseconds.
pub const HEADER_TIME: &str = "x-sn46-time";
/// That key's ed25519 signature (hex) over `wire::signing_bytes`.
pub const HEADER_SIGNATURE: &str = "x-sn46-signature";

/// The deadline of a call whose request and answer are small.
pub const SMALL_WAIT: Duration = Duration::from_secs(10);
/// The deadline of a call that carries a summary or a range of work.
pub const LARGE_WAIT: Duration = Duration::from_secs(30);
/// How often a call control did not answer is made: once, and once more.
pub const ATTEMPTS: u32 = 2;
/// The pause before the second attempt.
pub const RETRY_PAUSE: Duration = Duration::from_millis(250);
/// Room for an answer's framing beside its payload.
const ENVELOPE_BYTES: usize = 1_024;
/// The largest answer that carries a summary: its bytes and its payout lines.
const SUMMARY_ANSWER_BYTES_MAX: usize = SUMMARY_BYTES_MAX + SUMMARY_LINES_MAX * 128;
/// The most bytes of work one close reads: every row a close may read, in the most sets.
const WORK_TOTAL_BYTES_MAX: u64 =
    (WORK_ROWS_MAX * WORK_ROW_LEN + WORK_SETS_MAX * WORK_HEADER_LEN) as u64;

/// Which of the validator's two bound keys this process signs with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyRole {
    /// Reads, and everything a close writes: summaries, payout lines, the commit journal.
    Signer,
    /// Reads, and verdicts.
    Auditor,
}

impl KeyRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Signer => "signer",
            Self::Auditor => "auditor",
        }
    }
}

/// How long a call waits and how often it is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub small: Duration,
    pub large: Duration,
    pub attempts: u32,
    pub pause: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self { small: SMALL_WAIT, large: LARGE_WAIT, attempts: ATTEMPTS, pause: RETRY_PAUSE }
    }
}

/// One `POST`: where, what, and the bounds on its answer.
struct Call<'a> {
    path: &'a str,
    body: Bytes,
    /// Signed by this process's bound key; a binding is signed by the hotkey, inside its body.
    signed: bool,
    wait: Duration,
    answer_max: usize,
}

type Https = hyper_rustls::HttpsConnector<HttpConnector>;

/// One validator process's view of the ledger, through control. Cloning shares the connections.
#[derive(Debug, Clone)]
pub struct HttpSource {
    base: String,
    client: Client<Https, Full<Bytes>>,
    validator: Hotkey,
    role: KeyRole,
    key: Arc<SigningKey>,
    limits: Limits,
    /// The generation of the last binding sent.
    generation: Arc<AtomicU64>,
}

fn now_ms() -> u64 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    since.map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Whether `host` is this machine: `localhost` or a loopback address.
fn is_loopback(host: &str) -> bool {
    let address = host.trim_start_matches('[').trim_end_matches(']');
    host == "localhost" || address.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// `url` without a trailing slash, when it is `https://host[:port]` and nothing more. Plain
/// `http` only to this host (a test control, or a TLS tunnel's local end): to any other the
/// answers that decide what is paid would travel where anyone on the path writes them.
fn base_of(url: &str) -> Result<String, EndpointError> {
    let base = url.trim().trim_end_matches('/');
    let uri: hyper::Uri = base.parse().map_err(|_| EndpointError::Url("it does not parse"))?;
    let Some(authority) = uri.authority() else {
        return Err(EndpointError::Url("it names no host"));
    };
    if authority.as_str().contains('@') {
        return Err(EndpointError::Url("it carries a user or a password"));
    }
    if uri.path() != "/" || uri.query().is_some() {
        return Err(EndpointError::Url("it has a path or a query"));
    }
    match uri.scheme_str() {
        Some("https") => Ok(base.to_owned()),
        Some("http") if is_loopback(authority.host()) => Ok(base.to_owned()),
        Some("http") => Err(EndpointError::Url("plain http to another host")),
        _ => Err(EndpointError::Url("its scheme is not https")),
    }
}

/// The most bytes the answer to `request` may be.
fn answer_max(request: &Request) -> usize {
    let payload = match request {
        Request::WorkBytes { len, .. } => usize::try_from(*len).unwrap_or(usize::MAX),
        Request::WorkSets { .. } => WORK_SETS_MAX.saturating_mul(80),
        Request::RateCards { versions } => {
            versions.len().saturating_mul(RATE_FILE_BYTES_MAX.saturating_add(8))
        }
        Request::Start { .. }
        | Request::StoreSummary { .. }
        | Request::SummaryAt { .. }
        | Request::LatestSummary => SUMMARY_ANSWER_BYTES_MAX,
        Request::StorePayouts { .. } | Request::PayoutRows { .. } => SUMMARY_LINES_MAX * 128,
        Request::Watermark { .. }
        | Request::InsertVerdict { .. }
        | Request::Verdict { .. }
        | Request::RecordCommit { .. }
        | Request::CommitLanded { .. }
        | Request::CommitAt { .. } => wire::REASON_BYTES_MAX,
    };
    payload.saturating_add(ENVELOPE_BYTES)
}

/// An answer of another kind than its request's: [`HttpSource::ask`] lets none through.
const KIND: EpochError = EpochError::Corrupt("the ledger endpoint answered another request");

impl HttpSource {
    /// A client for `validator`'s ledger at `url` (`https://host`; `http` only on this host),
    /// signing as `role` with `key`.
    pub fn new(
        url: &str,
        validator: Hotkey,
        role: KeyRole,
        key: SigningKey,
    ) -> Result<Self, EndpointError> {
        let base = base_of(url)?;
        let roots =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| EndpointError::Url("no TLS protocol version for it"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_or_http()
            .enable_http1()
            .build();
        Ok(Self {
            base,
            client: Client::builder(TokioExecutor::new()).build(https),
            validator,
            role,
            key: Arc::new(key),
            limits: Limits::default(),
            generation: Arc::new(AtomicU64::new(0)),
        })
    }

    /// The same client with other deadlines and attempts.
    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Self {
        debug_assert!(limits.attempts >= 1, "a call is made at least once");
        self.limits = limits;
        self
    }

    fn down(&self, what: Outage) -> EndpointError {
        EndpointError::Down { endpoint: self.base.clone(), what }
    }

    /// One request of the wire and its answer, which is of the request's kind and no refusal.
    pub async fn ask(&self, request: &Request) -> Result<Answer, EndpointError> {
        let body = request.encode().map_err(|_| EndpointError::Request)?;
        let large = matches!(
            request,
            Request::WorkBytes { .. }
                | Request::Start { .. }
                | Request::StoreSummary { .. }
                | Request::SummaryAt { .. }
                | Request::LatestSummary
                | Request::RateCards { .. }
        );
        let call = Call {
            path: request.route(),
            body: body.into(),
            signed: true,
            wait: if large { self.limits.large } else { self.limits.small },
            answer_max: answer_max(request),
        };
        let bytes = self.post(&call).await?;
        let answer = Answer::decode(&bytes)
            .map_err(|_| EndpointError::Answer("the ledger endpoint's answer does not read"))?;
        if !request.is_answered_by(&answer) {
            return Err(EndpointError::Answer("the ledger endpoint answered another request"));
        }
        match answer {
            Answer::Refused(refusal) => Err(EndpointError::Refused(refusal)),
            answer => Ok(answer),
        }
    }

    /// `call`, made again after a pause when control did not answer it.
    async fn post(&self, call: &Call<'_>) -> Result<Bytes, EndpointError> {
        let mut made = 0u32;
        loop {
            made = made.saturating_add(1);
            let once = tokio::time::timeout(call.wait, self.once(call)).await;
            match once.unwrap_or_else(|_| Err(self.down(Outage::TimedOut))) {
                Err(e) if e.retried() && made < self.limits.attempts => {
                    tokio::time::sleep(self.limits.pause).await;
                }
                done => return done,
            }
        }
    }

    async fn once(&self, call: &Call<'_>) -> Result<Bytes, EndpointError> {
        let mut request = hyper::Request::post(format!("{}{}", self.base, call.path));
        if call.signed {
            let time_ms = now_ms();
            let signed = wire::signing_bytes(wire::METHOD, call.path, time_ms, &call.body)
                .ok_or(EndpointError::Request)?;
            request = request
                .header("content-type", "application/octet-stream")
                .header(HEADER_VALIDATOR, self.validator.to_string())
                .header(HEADER_KEY, self.role.as_str())
                .header(HEADER_TIME, time_ms.to_string())
                .header(HEADER_SIGNATURE, hex(&self.key.sign(&signed)));
        } else {
            request = request.header("content-type", "application/json");
        }
        let request =
            request.body(Full::new(call.body.clone())).map_err(|_| EndpointError::Request)?;
        let response =
            self.client.request(request).await.map_err(|_| self.down(Outage::NoAnswer))?;
        match response.status().as_u16() {
            200 => {}
            429 => return Err(self.down(Outage::Busy)),
            status @ 500..=599 => return Err(self.down(Outage::Status(status))),
            status => return Err(EndpointError::Rejected { endpoint: self.base.clone(), status }),
        }
        match Limited::new(response.into_body(), call.answer_max).collect().await {
            Ok(body) => Ok(body.to_bytes()),
            Err(e) if e.downcast_ref::<LengthLimitError>().is_some() => {
                Err(EndpointError::Answer("the ledger endpoint's answer is past its bound"))
            }
            Err(_) => Err(self.down(Outage::Cut)),
        }
    }

    async fn asked(&self, request: Request) -> Result<Answer, EpochError> {
        self.ask(&request).await.map_err(|e| e.into_source(0))
    }

    async fn summary(&self, request: Request) -> Result<Option<StoredSummary>, EpochError> {
        match self.asked(request).await? {
            Answer::Summary(found) => Ok(found),
            _ => Err(KIND),
        }
    }

    async fn commit(&self, request: Request) -> Result<Option<Commit>, EpochError> {
        match self.asked(request).await? {
            Answer::Commit(found) => Ok(found),
            _ => Err(KIND),
        }
    }

    async fn lines(&self, request: Request) -> Result<PayoutLines, EpochError> {
        match self.asked(request).await? {
            Answer::PayoutLines(lines) => Ok(lines),
            _ => Err(KIND),
        }
    }

    /// The bytes of one work set, fetched in ranges of at most [`WORK_BYTES_MAX`], each the
    /// range asked for. Whether they are the set is [`tile`]'s to say, by its hash.
    async fn set_bytes(&self, set: &WorkSet) -> Result<Vec<u8>, EpochError> {
        let mut bytes: Vec<u8> = Vec::new();
        loop {
            let offset = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
            let left = set.len.saturating_sub(offset);
            if left == 0 {
                return Ok(bytes);
            }
            let len = u32::try_from(left).unwrap_or(u32::MAX).min(WORK_BYTES_MAX);
            let request = Request::WorkBytes { key: set.key, offset, len };
            let Answer::WorkBytes(part) = self.asked(request).await? else { return Err(KIND) };
            let asked = part.key == set.key && part.offset == offset;
            if !asked || u32::try_from(part.bytes.len()).ok() != Some(len) {
                return Err(EpochError::Corrupt("a range of a work set is not the one asked for"));
            }
            bytes.extend_from_slice(&part.bytes);
        }
    }
}

impl EpochSource for HttpSource {
    /// `None` also for a watermark recorded without its work set while no summary of ours is
    /// stored for the epoch: its work cannot be read here until control records the set.
    async fn watermark_at(&self, key: i64) -> Result<Option<Watermark>, EpochError> {
        let Answer::Watermark(found) = self.asked(Request::Watermark { key }).await? else {
            return Err(KIND);
        };
        match found {
            Some(watermark) if !watermark.work_recorded => {
                Ok(self.summary_at(key).await?.map(|_| watermark))
            }
            found => Ok(found),
        }
    }

    async fn start(&self, key: i64) -> Result<Option<Earlier>, EpochError> {
        match self.asked(Request::Start { key }).await? {
            Answer::Start(found) => Ok(found),
            _ => Err(KIND),
        }
    }

    async fn work(&self, from_seq: u64, to_seq: u64) -> Result<Vec<Work>, EpochError> {
        let request = Request::WorkSets { from_seq, to_seq };
        let Answer::WorkSets(sets) = self.asked(request).await? else { return Err(KIND) };
        let total = sets.iter().fold(0u64, |sum, set| sum.saturating_add(set.len));
        if total > WORK_TOTAL_BYTES_MAX {
            return Err(EpochError::Range("more settlements in one close than it reads"));
        }
        let mut whole = Vec::with_capacity(sets.len());
        for set in sets {
            let bytes = self.set_bytes(&set).await?;
            whole.push((set, bytes));
        }
        tile(&whole, from_seq, to_seq)
    }

    async fn rate_cards(&self, versions: &[RateVersion]) -> Result<Vec<RateCard>, EpochError> {
        let cited = versions.len();
        if cited > RATE_CARDS_CITED_MAX {
            return Err(EpochError::TooManyCards { cited });
        }
        let request = Request::RateCards { versions: versions.to_vec() };
        let answer = self.ask(&request).await.map_err(|e| e.into_source(cited))?;
        let Answer::RateCards(stored) = answer else { return Err(KIND) };
        let asked_for = stored.iter().all(|card| versions.contains(&card.version));
        if !asked_for || !stored.is_sorted_by(|a, b| a.version < b.version) {
            return Err(EpochError::Corrupt("rate cards that were not asked for"));
        }
        let mut cards = Vec::with_capacity(stored.len());
        for file in stored {
            let card = *parse_rate_file(&file.body, Reading::Stored)?.card();
            if card.version() != file.version {
                return Err(EpochError::Corrupt("a rate card under another version than its own"));
            }
            cards.push(card);
        }
        Ok(cards)
    }

    async fn store_summary(&self, summary: &StoredSummary) -> Result<StoredSummary, EpochError> {
        let stored = self.summary(Request::StoreSummary { summary: summary.clone() }).await?;
        stored.ok_or(EpochError::Corrupt("a stored summary was answered with none"))
    }

    async fn summary_at(&self, key: i64) -> Result<Option<StoredSummary>, EpochError> {
        self.summary(Request::SummaryAt { key }).await
    }

    async fn latest_summary(&self) -> Result<Option<StoredSummary>, EpochError> {
        self.summary(Request::LatestSummary).await
    }

    /// `at_ms`, when the auditor gave the verdict, travels in the request, under its signature,
    /// and is the same on every try of the call: a try sent again after an answer that was lost
    /// is the same verdict at the same time, so it never overtakes a later audit's. (The time a
    /// try is signed at is new each time and orders nothing.) The answer is the verdict that
    /// stands on the summary, which is another one when a later audit's was stored first.
    async fn insert_verdict(&self, verdict: &Verdict, at_ms: u64) -> Result<Verdict, EpochError> {
        match self.asked(Request::InsertVerdict { verdict: verdict.clone(), at_ms }).await? {
            Answer::Verdict(Some(stands))
                if stands.key == verdict.key && stands.hash == verdict.hash =>
            {
                Ok(stands)
            }
            _ => Err(EpochError::Corrupt("a written verdict was answered with another summary's")),
        }
    }

    async fn verdict(&self, key: i64, hash: &[u8; 32]) -> Result<Option<Verdict>, EpochError> {
        match self.asked(Request::Verdict { key, hash: *hash }).await? {
            // A verdict is on one summary: an `ok` given to another epoch or other bytes (each
            // genuinely signed by the auditor) must not let this one's row out.
            Answer::Verdict(Some(found)) if found.key != key || found.hash != *hash => {
                Err(EpochError::Corrupt("a verdict on another summary than the one asked for"))
            }
            Answer::Verdict(found) => Ok(found),
            _ => Err(KIND),
        }
    }

    async fn store_payouts(
        &self,
        key: i64,
        summary_hash: &[u8; 32],
        rows: &[PayoutRow],
    ) -> Result<PayoutLines, EpochError> {
        let summary_hash = *summary_hash;
        self.lines(Request::StorePayouts { key, summary_hash, rows: rows.to_vec() }).await
    }

    async fn payout_rows(&self, key: i64) -> Result<PayoutLines, EpochError> {
        self.lines(Request::PayoutRows { key }).await
    }

    async fn record_commit(&self, commit: &Commit) -> Result<Commit, EpochError> {
        let journalled = self.commit(Request::RecordCommit { commit: *commit }).await?;
        journalled.ok_or(EpochError::Corrupt("a journalled commit was answered with none"))
    }

    async fn commit_landed(&self, key: i64, block: u64) -> Result<Option<Commit>, EpochError> {
        self.commit(Request::CommitLanded { key, block }).await
    }

    async fn commit_at(&self, key: i64) -> Result<Option<Commit>, EpochError> {
        self.commit(Request::CommitAt { key }).await
    }
}

sn46_types::static_check!(ATTEMPTS >= 1, "a call is made at least once");
// Control gives a body 60 s to arrive (413 past it) and judges the signed time again when it
// has (401 past the window). Each try is signed when it is sent and given up before either.
sn46_types::static_check!(
    LARGE_WAIT.as_millis() < wire::SKEW_MS_MAX as u128
        && SMALL_WAIT.as_millis() <= LARGE_WAIT.as_millis(),
    "a try ends inside control's window for its signature and its body"
);
