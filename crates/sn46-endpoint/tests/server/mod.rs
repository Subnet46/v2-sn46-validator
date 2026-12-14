//! Control's side of the ledger endpoint for tests, in process, over the memory ledger: the
//! wire's routes with control's checks (the four headers, the 60 s rule, a bound key's signature,
//! the auditor's key for verdicts only, a summary signed by the bound signer key, a verdict by
//! the auditor's), the binding with its rising generation, and work served as recorded work sets
//! in byte ranges. Faults are switched on by the test: control away, a status, an answer cut or
//! too large, a tampered work range, a stall.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::disallowed_macros,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]

use std::collections::{BTreeMap, HashMap};
use std::future::Future as _;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Frame, Incoming};
use hyper::{HeaderMap, Request as HttpRequest, Response};
use sn46_endpoint::bind::{BIND, Binding};
use sn46_endpoint::{HEADER_KEY, HEADER_SIGNATURE, HEADER_TIME, HEADER_VALIDATOR};
use sn46_epoch::EpochError;
use sn46_epoch::feed::wire::{self, Answer, Refusal, Request, StoredCard, WorkBytes};
use sn46_epoch::feed::{WorkSet, encode_work};
use sn46_epoch::mem::{MemLedger, MemSource};
use sn46_epoch::source::{EpochSource, StoredSummary, Verdict};
use sn46_hop::crypto::{ed25519_valid, sha256};
use sn46_hop::http::unhex;
use sn46_types::epoch::EpochSummary;
use sn46_types::ids::Hotkey;
use sn46_types::trust::PublicKey;

type Body = BoxBody<Bytes, std::io::Error>;

/// What the server does instead of serving.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    None,
    /// Every request gets this status.
    Status(u16),
    /// The next `n` requests get a 503, then it serves.
    Unavailable(u32),
    /// The next `n` requests get control's 503 of a full budget for bodies in flight (the body
    /// is not read), then it serves.
    Busy(u32),
    /// Every request is answered with this refusal of the ledger.
    Refuse(Refusal),
    /// A 200 whose body breaks off.
    Cut,
    /// A 200 with this many bytes.
    Oversize(usize),
    /// Ranges of work past the first have one byte changed.
    TamperWork,
    /// No answer.
    Stall,
    /// Whatever verdict is asked for or written, the answer is the one stored on this summary.
    VerdictOf(i64, [u8; 32]),
    /// A summary to store is refused with this; every other request is served.
    RefuseSummary(Refusal),
    /// The next `n` requests are served and what they wrote is stored, but the answer breaks
    /// off on its way.
    LoseAnswer(u32),
}

impl Fault {
    /// The summary whose verdict answers `request` instead of its own.
    const fn verdict_for(self, request: &Request) -> Option<(i64, [u8; 32])> {
        match (self, request) {
            (
                Self::VerdictOf(key, hash),
                Request::Verdict { .. } | Request::InsertVerdict { .. },
            ) => Some((key, hash)),
            _ => None,
        }
    }
}

#[derive(Default)]
struct State {
    ledger: MemLedger,
    /// The epochs with a watermark, in order, and whether a work set was recorded with it.
    epochs: Mutex<Vec<(i64, bool)>>,
    cards: Mutex<BTreeMap<u32, Vec<u8>>>,
    bindings: Mutex<HashMap<Hotkey, Binding>>,
    fault: Mutex<Option<Fault>>,
    requests: AtomicU32,
    routes: Mutex<Vec<String>>,
    /// Control is stopped: a request that still arrives on an open connection gets no answer.
    away: AtomicBool,
}

/// The test's control. Dropping it stops it.
pub struct Server {
    addr: SocketAddr,
    state: Arc<State>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}

/// A body that breaks off after its first bytes are on the wire.
struct CutBody {
    first: Option<Bytes>,
    /// Time for the head and the first bytes to be written before the break.
    pause: Pin<Box<tokio::time::Sleep>>,
}

impl hyper::body::Body for CutBody {
    type Data = Bytes;
    type Error = std::io::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if let Some(bytes) = self.first.take() {
            return Poll::Ready(Some(Ok(Frame::data(bytes))));
        }
        std::task::ready!(self.pause.as_mut().poll(cx));
        Poll::Ready(Some(Err(std::io::Error::other("cut"))))
    }
}

fn whole(status: u16, bytes: Vec<u8>) -> Response<Body> {
    let body = Full::new(Bytes::from(bytes)).map_err(|never| match never {}).boxed();
    Response::builder().status(status).body(body).unwrap()
}

fn error(status: u16, message: &str) -> Response<Body> {
    whole(status, serde_json::json!({ "error": message }).to_string().into_bytes())
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

/// The body of a binding, as control reads it.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct BindRequest {
    hotkey: Hotkey,
    signer_key: String,
    auditor_key: String,
    generation: u64,
    signature: String,
}

impl Server {
    /// Control over `ledger`, listening on a port of its own.
    pub async fn start(ledger: MemLedger) -> Self {
        let state = Arc::new(State { ledger, ..State::default() });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = Self { addr, state, task: Mutex::new(None) };
        server.serve(listener);
        server
    }

    fn serve(&self, listener: tokio::net::TcpListener) {
        let state = self.state.clone();
        state.away.store(false, Ordering::Release);
        let task = tokio::spawn(async move {
            // Connections end with the task: a stopped control answers on none of them.
            let mut connections = tokio::task::JoinSet::new();
            loop {
                let Ok((stream, _)) = listener.accept().await else { return };
                let state = state.clone();
                connections.spawn(async move {
                    let service = hyper::service::service_fn(move |request| {
                        let state = state.clone();
                        async move {
                            if state.away.load(Ordering::Acquire) {
                                return Err(std::io::Error::other("control is away"));
                            }
                            Ok(state.handle(request).await)
                        }
                    });
                    let io = hyper_util::rt::TokioIo::new(stream);
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, service)
                        .await;
                });
            }
        });
        *self.task.lock().unwrap() = Some(task);
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Control goes away: nothing listens and open connections are dropped.
    pub fn stop(&self) {
        self.state.away.store(true, Ordering::Release);
        if let Some(task) = self.task.lock().unwrap().take() {
            task.abort();
        }
    }

    /// Control comes back on the same address.
    pub async fn restart(&self) {
        self.stop();
        for _ in 0..200 {
            if let Ok(listener) = tokio::net::TcpListener::bind(self.addr).await {
                self.serve(listener);
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("the test server's port did not come free");
    }

    pub fn fault(&self, fault: Fault) {
        *self.state.fault.lock().unwrap() = Some(fault);
    }

    /// How many requests arrived.
    pub fn requests(&self) -> u32 {
        self.state.requests.load(Ordering::Acquire)
    }

    /// The paths of the requests that arrived, in order.
    pub fn routes(&self) -> Vec<String> {
        self.state.routes.lock().unwrap().clone()
    }

    /// The keys bound to `hotkey`, as if it had bound them.
    pub fn bound(&self, hotkey: Hotkey, signer: PublicKey, auditor: PublicKey) {
        let binding = Binding { hotkey, signer, auditor, generation: 1 };
        self.state.bindings.lock().unwrap().insert(hotkey, binding);
    }

    /// Puts `binding` in place of the one held for its hotkey.
    pub fn hold(&self, binding: Binding) {
        self.state.bindings.lock().unwrap().insert(binding.hotkey, binding);
    }

    /// The binding held for `hotkey`.
    pub fn binding(&self, hotkey: &Hotkey) -> Option<Binding> {
        self.state.bindings.lock().unwrap().get(hotkey).copied()
    }

    /// The boundary job: the watermark of epoch `key` with its work set, once.
    pub fn boundary(&self, key: i64) {
        self.watermark(key, true);
    }

    /// A watermark from before work sets were recorded.
    pub fn legacy_boundary(&self, key: i64) {
        self.watermark(key, false);
    }

    fn watermark(&self, key: i64, recorded: bool) {
        let mut epochs = self.state.epochs.lock().unwrap();
        if epochs.iter().any(|(known, _)| *known == key) {
            return;
        }
        if recorded {
            self.state.ledger.record_watermark(key).unwrap();
        } else {
            self.state.ledger.record_legacy_watermark(key).unwrap();
        }
        epochs.push((key, recorded));
    }

    /// Loads a rate file, as control does.
    pub fn load_card(&self, version: u32, body: &[u8]) {
        assert!(self.state.ledger.load_card(version, body), "version {version} twice");
        self.state.cards.lock().unwrap().insert(version, body.to_vec());
    }
}

impl State {
    async fn handle(&self, request: HttpRequest<Incoming>) -> Response<Body> {
        self.requests.fetch_add(1, Ordering::AcqRel);
        let path = request.uri().path().to_owned();
        self.routes.lock().unwrap().push(path.clone());
        let fault = self.fault.lock().unwrap().unwrap_or(Fault::None);
        match fault {
            Fault::Status(status) => return error(status, "the test says so"),
            Fault::Unavailable(left) if left > 0 => {
                *self.fault.lock().unwrap() = Some(Fault::Unavailable(left - 1));
                return error(503, "the ledger is unavailable");
            }
            Fault::Busy(left) if left > 0 => {
                *self.fault.lock().unwrap() = Some(Fault::Busy(left - 1));
                return error(503, "the ledger endpoint is reading all it may; retry");
            }
            Fault::Refuse(refusal) => {
                return whole(200, Answer::Refused(refusal).encode().unwrap());
            }
            Fault::Cut => return cut(),
            Fault::Oversize(len) => return whole(200, vec![0; len]),
            Fault::Stall => std::future::pending::<()>().await,
            Fault::None
            | Fault::Unavailable(_)
            | Fault::Busy(_)
            | Fault::TamperWork
            | Fault::VerdictOf(..)
            | Fault::RefuseSummary(_)
            | Fault::LoseAnswer(_) => {}
        }
        let (head, body) = request.into_parts();
        let body = body.collect().await.unwrap().to_bytes();
        if path == BIND {
            return self.bind(&body);
        }
        if head.method != hyper::Method::POST || !wire::ROUTES.contains(&path.as_str()) {
            return error(404, "no such ledger route");
        }
        let served = self.serve(&head.headers, &path, &body, fault).await;
        if let Fault::LoseAnswer(left) = fault
            && left > 0
        {
            *self.fault.lock().unwrap() = Some(Fault::LoseAnswer(left - 1));
            return cut();
        }
        match served {
            Ok(answer) => whole(200, answer.encode().unwrap()),
            Err((status, message)) => error(status, message),
        }
    }

    /// Control's `bind`: the hotkey's signature over the binding's text, a timely generation
    /// above the one held.
    fn bind(&self, body: &[u8]) -> Response<Body> {
        let Ok(asked) = serde_json::from_slice::<BindRequest>(body) else {
            return error(400, "the body is not this route's request");
        };
        let keys =
            unhex::<32>(asked.signer_key.as_bytes()).zip(unhex(asked.auditor_key.as_bytes()));
        // As control: two keys, and a generation that is a time of signing.
        let keys = keys.filter(|(signer, auditor)| signer != auditor && asked.generation != 0);
        let Some((signer, auditor)) = keys else {
            return error(400, "the body is not this route's request");
        };
        let (hotkey, generation) = (asked.hotkey, asked.generation);
        // Control's text, written out here on its own: a drift in the client's shows.
        let text = format!(
            "sn46.v2.ledger-bind/1\nhotkey={hotkey}\nsigner={}\nauditor={}\ngeneration={}",
            asked.signer_key.to_lowercase(),
            asked.auditor_key.to_lowercase(),
            generation,
        );
        let public = subxt_signer::sr25519::PublicKey(*hotkey.public_key());
        let signed = unhex::<64>(asked.signature.as_bytes()).is_some_and(|signature| {
            subxt_signer::sr25519::verify(
                &subxt_signer::sr25519::Signature(signature),
                text,
                &public,
            )
        });
        if !signed {
            return error(401, "the signature does not verify");
        }
        if !wire::timely(generation, now_ms()) {
            return error(401, "the request time is more than 60 s from control's clock");
        }
        let new = Binding { hotkey, signer, auditor, generation };
        let mut bindings = self.bindings.lock().unwrap();
        match bindings.get(&hotkey) {
            Some(held) if *held == new => {}
            Some(held) if held.generation >= generation => {
                return error(409, "a binding of this generation or a later one is held");
            }
            _ => drop(bindings.insert(hotkey, new)),
        }
        whole(
            200,
            serde_json::json!({ "bound": hotkey, "generation": generation }).to_string().into(),
        )
    }

    async fn serve(
        &self,
        headers: &HeaderMap,
        path: &str,
        body: &[u8],
        fault: Fault,
    ) -> Result<Answer, (u16, &'static str)> {
        let parsed = (|| {
            let hotkey: Hotkey = header(headers, HEADER_VALIDATOR)?.parse().ok()?;
            let auditor = match header(headers, HEADER_KEY)? {
                "signer" => false,
                "auditor" => true,
                _ => return None,
            };
            let time_ms: u64 = header(headers, HEADER_TIME)?.parse().ok()?;
            let signature = unhex::<64>(header(headers, HEADER_SIGNATURE)?.as_bytes())?;
            Some((hotkey, auditor, time_ms, signature))
        })();
        let (hotkey, auditor, time_ms, signature) =
            parsed.ok_or((401, "the request is not signed"))?;
        if !wire::timely(time_ms, now_ms()) {
            return Err((401, "the request time is more than 60 s from control's clock"));
        }
        let binding = self.bindings.lock().unwrap().get(&hotkey).copied();
        let binding = binding.ok_or((401, "no keys are bound to this hotkey"))?;
        let key = if auditor { binding.auditor } else { binding.signer };
        let signed = wire::signing_bytes(wire::METHOD, path, time_ms, body).unwrap();
        if !ed25519_valid(&key, &signed, &signature) {
            return Err((401, "the signature does not verify"));
        }
        let request =
            Request::decode(body).map_err(|_| (400, "the body is not this route's request"))?;
        if request.route() != path {
            return Err((400, "the body is not this route's request"));
        }
        let writes = matches!(
            request,
            Request::StoreSummary { .. }
                | Request::InsertVerdict { .. }
                | Request::StorePayouts { .. }
                | Request::RecordCommit { .. }
                | Request::CommitLanded { .. }
        );
        let may =
            if auditor { request.is_the_auditors() || !writes } else { !request.is_the_auditors() };
        if !may {
            return Err((403, "this key may not send this request"));
        }
        let source = self.ledger.source(hotkey);
        match self.answered(&source, (&key, time_ms), request, fault).await {
            Ok(answer) => Ok(answer),
            Err(Failed::Request) => Err((401, "the signature does not verify")),
            Err(Failed::Ledger(e)) => Ok(Answer::Refused(Refusal::of(&e))),
        }
    }

    async fn answered(
        &self,
        source: &MemSource,
        (key, time_ms): (&PublicKey, u64),
        request: Request,
        fault: Fault,
    ) -> Result<Answer, Failed> {
        if let Some((key, hash)) = fault.verdict_for(&request) {
            return Ok(Answer::Verdict(source.verdict(key, &hash).await?));
        }
        Ok(match request {
            Request::Watermark { key } => Answer::Watermark(source.watermark_at(key).await?),
            Request::Start { key } => Answer::Start(source.start(key).await?),
            Request::WorkSets { from_seq, to_seq } => {
                let sets = self.work_sets(source).await?;
                // As control: a set that covers no settlement is not listed.
                let holds = |set: &WorkSet| set.to_seq > set.from_seq;
                let within = |s: &WorkSet| s.from_seq >= from_seq && s.to_seq <= to_seq && holds(s);
                Answer::WorkSets(sets.into_iter().map(|(set, _)| set).filter(within).collect())
            }
            Request::WorkBytes { key, offset, len } => {
                let sets = self.work_sets(source).await?;
                let found = sets.into_iter().find(|(set, _)| set.key == key);
                let (_, bytes) = found.ok_or(EpochError::Range("no such work set"))?;
                let from = (offset as usize).min(bytes.len());
                let mut bytes = bytes[from..(from + len as usize).min(bytes.len())].to_vec();
                if fault == Fault::TamperWork && offset > 0 {
                    bytes[0] ^= 1;
                }
                Answer::WorkBytes(WorkBytes { key, offset, bytes })
            }
            Request::RateCards { versions } => {
                let cards = self.cards.lock().unwrap();
                let mut wanted: Vec<u32> = versions.iter().map(|v| v.get()).collect();
                wanted.sort_unstable();
                wanted.dedup();
                let stored = |version: &u32| {
                    let body = cards.get(version)?.clone();
                    Some(StoredCard { version: sn46_types::ids::RateVersion::new(*version), body })
                };
                Answer::RateCards(wanted.iter().filter_map(stored).collect())
            }
            Request::StoreSummary { summary } => {
                let signed = own_summary(key, &summary)?;
                if let Fault::RefuseSummary(refusal) = fault {
                    return Ok(Answer::Refused(refusal));
                }
                // As control: only an epoch it recorded, up to the watermark it recorded.
                let recorded = source.watermark_at(summary.key).await?;
                if recorded.is_none_or(|mark| mark.to_seq != signed.watermarks.to_seq()) {
                    return Err(Failed::Ledger(EpochError::NotTheStart));
                }
                Answer::Summary(Some(source.store_summary(&summary).await?))
            }
            Request::SummaryAt { key } => Answer::Summary(source.summary_at(key).await?),
            Request::LatestSummary => Answer::Summary(source.latest_summary().await?),
            Request::InsertVerdict { verdict, at_ms } => {
                let signature = <[u8; 64]>::try_from(verdict.signature.as_slice());
                let signed = Verdict::signed_bytes(verdict.key, &verdict.hash, verdict.ok);
                if !signature.is_ok_and(|signature| ed25519_valid(key, &signed, &signature)) {
                    return Err(Failed::Request);
                }
                // As control: given at the time the auditor names in the signed request (the
                // same on every try), answered with what stands. A time past the signing
                // window ahead of the request's could not be when the verdict was given.
                if at_ms > time_ms.saturating_add(wire::SKEW_MS_MAX) {
                    return Err(Failed::Ledger(EpochError::Range("verdict time")));
                }
                Answer::Verdict(Some(source.insert_verdict(&verdict, at_ms).await?))
            }
            Request::Verdict { key, hash } => Answer::Verdict(source.verdict(key, &hash).await?),
            Request::StorePayouts { key, summary_hash, rows } => {
                let stored = source.summary_at(key).await?;
                if !stored.is_some_and(|summary| summary.hash == summary_hash) {
                    return Err(Failed::Ledger(EpochError::OtherPayouts));
                }
                Answer::PayoutLines(source.store_payouts(key, &summary_hash, &rows).await?)
            }
            Request::PayoutRows { key } => Answer::PayoutLines(source.payout_rows(key).await?),
            Request::RecordCommit { commit } => {
                Answer::Commit(Some(source.record_commit(&commit).await?))
            }
            Request::CommitLanded { key, block } => {
                Answer::Commit(source.commit_landed(key, block).await?)
            }
            Request::CommitAt { key } => Answer::Commit(source.commit_at(key).await?),
        })
    }

    /// The recorded work sets with their bytes, ascending: each from the watermark before it.
    async fn work_sets(&self, source: &MemSource) -> Result<Vec<(WorkSet, Vec<u8>)>, EpochError> {
        let epochs = self.epochs.lock().unwrap().clone();
        let (mut sets, mut from_seq) = (Vec::new(), 0u64);
        for (key, recorded) in epochs {
            let to_seq = source.watermark_at(key).await?.unwrap().to_seq;
            if recorded {
                let rows = source.work(from_seq, to_seq).await?;
                let bytes = encode_work(&rows).unwrap();
                let (sha256, len) = (sha256(&bytes), bytes.len() as u64);
                let set = WorkSet { key, from_seq, to_seq, rows: rows.len() as u64, sha256, len };
                sets.push((set, bytes));
            }
            from_seq = to_seq;
        }
        Ok(sets)
    }
}

/// A 200 whose body breaks off after its first bytes.
fn cut() -> Response<Body> {
    let pause = Box::pin(tokio::time::sleep(std::time::Duration::from_millis(50)));
    let body = CutBody { first: Some(Bytes::from_static(b"SN46LED1")), pause }.boxed();
    Response::builder().status(200).body(body).unwrap()
}

enum Failed {
    /// What was to be stored is not signed by the caller's bound key.
    Request,
    Ledger(EpochError),
}

impl From<EpochError> for Failed {
    fn from(e: EpochError) -> Self {
        Self::Ledger(e)
    }
}

/// Control's rule for a summary: signed by the caller's signer key, under its own key and hash.
fn own_summary(signer: &PublicKey, stored: &StoredSummary) -> Result<EpochSummary, Failed> {
    let signature =
        <[u8; 64]>::try_from(stored.signature.as_slice()).map_err(|_| Failed::Request)?;
    let summary = sn46_hop::signed::open_summary(signer, &stored.bytes, &signature, ed25519_valid)
        .ok_or(Failed::Request)?;
    let names_itself = sn46_epoch::key_of(&summary.claim_epoch).ok() == Some(stored.key);
    if !names_itself || sha256(&stored.bytes) != stored.hash {
        return Err(Failed::Request);
    }
    Ok(summary)
}
