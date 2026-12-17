//! What the updater reads to judge a release (ADR 0024): one line, rewritten whole at every
//! phase change in the unit's runtime directory, and the round lock held while a tick (or a
//! watchdog look) runs. The line is made from the tick's own report ([`TickReport`]): nothing is
//! folded into one word.
//!
//! The primary:
//! `v3 <rev> primary <tick|wait> <since_ms> <last> <last_end_ms> <restart_ok> <overruns>
//! <failing_since_ms> <epoch> <close> <audit> <send>`
//!
//! The watchdog:
//! `v3 <rev> watchdog <check|wait> <since_ms> <last> <last_end_ms> <restart_ok> <overruns>
//! <failing_since_ms> <epoch> <watch>`
//!
//! - `rev`: the 40-hex git revision built in (`SN46_GIT_REV`), zeros in a dev build. The line is
//!   held in memory and starts empty with the process, so everything it says was done by `rev`;
//! - `last`: `ok` when no operation of the last tick failed (one that waits has not failed), `err`
//!   when one did, `none` before the first; `last_end_ms` when it ended (0 for none);
//! - `restart_ok`: `0` near a boundary or while a close is owed or a row waits to be sent, else
//!   `1`;
//! - `overruns`: rounds of `rev` that ran past [`TICK_MAX`] since the unit was last stopped. The
//!   process that overran writes the count and exits; the one systemd starts in its place takes it
//!   over from the line it finds (the units keep their runtime directory over a restart), so the
//!   updater still sees it when systemd no longer knows how the process before ended;
//! - `failing_since_ms`: when the first of the rounds that have failed without a break since ended,
//!   `-` once a round went through (and before the first). Written by the process at every round,
//!   so it says how long `rev` has not ticked whenever the updater looks; taken over from the
//!   predecessor's line like `overruns`;
//! - `epoch`: the newest boundary (the claim epoch's last block) this process decided anything at,
//!   `-` before the first;
//! - `close`, `audit`, `send`: what was decided for that epoch, each `ok` (done), `err` (failed at
//!   its last try) or `-` (not decided: not due yet, or waiting, say for the watermark or the rate
//!   limit); `send` may also be `unsent`: the row closed for the epoch will never be sent (closed
//!   after its send window, or not planned again at a start in mode A), its claims carry, and
//!   `SendFailed` said so. A later try of the same epoch replaces an earlier one (an `unsent`
//!   leaves an `err` standing);
//! - `watch`: `ok` when every look of the watchdog since the boundary before went through.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use sn46_chain::blocks_to_boundary;

use crate::cycle::report::{Outcome, Step, TickReport};

/// The longest one tick (with its ledger binding) may run; past it the process exits
/// [`EXIT_TICK_OVERRUN`] and systemd starts it again.
pub const TICK_MAX: Duration = Duration::from_secs(20 * 60);
/// The exit status for a tick past [`TICK_MAX`] (sysexits.h `EX_TEMPFAIL`).
pub const EXIT_TICK_OVERRUN: u8 = 75;
/// Between two ticks of the primary.
pub const TICK: Duration = Duration::from_secs(2);
/// Between two looks of the watchdog.
pub const WATCH: Duration = Duration::from_secs(6);
/// Chain outages in a row after which a unit makes its node connection anew.
pub const RECONNECT_AFTER: u32 = 5;
/// What a restarted process needs before its first tick ends: start, connect, recover.
pub const START_MAX: Duration = Duration::from_secs(60);
/// The chain's block time, to turn the window into blocks.
pub const BLOCK_MS: u64 = 12_000;
/// The report file's name in the runtime directory.
pub const REPORT: &str = "report";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Primary,
    Watchdog,
}

impl Role {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Watchdog => "watchdog",
        }
    }
    /// The phase word while one round runs.
    pub const fn busy(self) -> &'static str {
        match self {
            Self::Primary => "tick",
            Self::Watchdog => "check",
        }
    }
    pub const fn lock_file(self) -> &'static str {
        match self {
            Self::Primary => "tick.lock",
            Self::Watchdog => "check.lock",
        }
    }
}

/// Where the chain stood at the end of a round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct View {
    pub head: u64,
    pub last_epoch: u64,
    pub tempo: u16,
}

/// Blocks before a boundary in which a restart is not welcome: the time a tick and a start may
/// take, at most a third of the epoch (short test tempos would otherwise never allow one).
pub fn window_blocks(tempo: u16) -> u64 {
    let budget = TICK_MAX.saturating_add(START_MAX).as_millis().checked_div(u128::from(BLOCK_MS));
    let budget = budget.and_then(|b| u64::try_from(b).ok()).unwrap_or(u64::MAX);
    // Rounded down: a shorter window only ever allows a restart a block earlier.
    budget.min(u64::from(tempo).checked_div(3).unwrap_or(0))
}

/// Whether the unit may be restarted now: not within [`window_blocks`] of the next boundary.
pub fn restart_ok(view: View) -> bool {
    if view.tempo == 0 {
        return false;
    }
    blocks_to_boundary(view.head, view.last_epoch, view.tempo) > window_blocks(view.tempo)
}

/// Whether a restart is welcome after a round. Normally: the unit holds nothing a restart would
/// interrupt (`idle`) and the boundary is not near (`view`; not read, it may be). A release the
/// chain's runtime has left behind (`left_behind`: a runtime upgrade changed an item the client
/// uses, so every read and write is refused) can do nothing at a boundary and finish nothing it
/// holds: the restart onto a release made for the runtime is welcome at once. Without this the
/// updater would wait for a `restart_ok 1` that never comes, and the release that restores the
/// service would never be installed.
pub fn restart_welcome(left_behind: bool, idle: bool, view: Option<View>) -> bool {
    left_behind || (idle && view.is_some_and(restart_ok))
}

/// The revision built in, from `SN46_GIT_REV` (40 hex); zeros when absent or malformed.
pub fn built_rev() -> [u8; 20] {
    option_env!("SN46_GIT_REV")
        .and_then(|hex| sn46_hop::http::unhex::<20>(hex.as_bytes()))
        .unwrap_or([0; 20])
}

/// What an operation decided for a boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Done: `ok`.
    Ok,
    /// Failed at its last try: `err`.
    Err,
    /// The send only: the row closed for the epoch is never sent (closed after its send window,
    /// or not planned again at a start in mode A), logged as `SendFailed`: `unsent`.
    Unsent,
}

impl Decision {
    pub const fn word(decision: Option<Self>) -> &'static str {
        match decision {
            Some(Self::Ok) => "ok",
            Some(Self::Err) => "err",
            Some(Self::Unsent) => "unsent",
            None => "-",
        }
    }
}

/// What the primary decided at one boundary: `None` is not decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Boundary {
    /// The claim epoch's last block.
    pub epoch: u64,
    pub close: Option<Decision>,
    pub audit: Option<Decision>,
    pub send: Option<Decision>,
}

/// A step's decision and the boundary it is about: done, failed or unsent. One that was not due
/// or that waits has decided nothing.
fn decided(step: &Step) -> Option<(u64, Decision)> {
    let epoch = step.epoch?.end().get();
    match step.outcome {
        Outcome::Done => Some((epoch, Decision::Ok)),
        Outcome::Failed(_) => Some((epoch, Decision::Err)),
        Outcome::Unsent(_) => Some((epoch, Decision::Unsent)),
        Outcome::NotDue | Outcome::Waiting(_) => None,
    }
}

impl Boundary {
    const fn at(epoch: u64) -> Self {
        Self { epoch, close: None, audit: None, send: None }
    }

    /// The boundary after a tick: a decision about a newer epoch starts it afresh, one about an
    /// older epoch changes nothing, and a later try of the same epoch replaces the earlier one,
    /// except that a row given up as unsent leaves a failed send failed (it was not sent because
    /// its sends failed).
    fn after(held: Option<Self>, tick: &TickReport) -> Option<Self> {
        let held = Self::with(held, &tick.close, |b, d| b.close = Some(d));
        let held = Self::with(held, &tick.audit, |b, d| b.audit = Some(d));
        let held = Self::with(held, &tick.reaudit, |b, d| b.audit = Some(d));
        Self::with(held, &tick.send, |b, d| {
            if !(d == Decision::Unsent && b.send == Some(Decision::Err)) {
                b.send = Some(d);
            }
        })
    }

    /// `held` with what `step` decided put down by `set`.
    fn with(held: Option<Self>, step: &Step, set: impl Fn(&mut Self, Decision)) -> Option<Self> {
        let Some((epoch, ok)) = decided(step) else { return held };
        let mut boundary = match held {
            Some(b) if b.epoch > epoch => return held,
            Some(b) if b.epoch == epoch => b,
            _ => Self::at(epoch),
        };
        set(&mut boundary, ok);
        debug_assert!(held.is_none_or(|b| b.epoch <= boundary.epoch), "boundaries only rise");
        Some(boundary)
    }
}

/// What the role decided at its newest boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Decided {
    Primary(Option<Boundary>),
    Watchdog(Option<(u64, bool)>),
}

/// The report's fields, kept between rounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    rev: [u8; 20],
    role: Role,
    busy: bool,
    since_ms: u64,
    last: Option<(bool, u64)>,
    restart_ok: bool,
    overruns: u32,
    /// When the first of the rounds failing without a break ended.
    failing_since: Option<u64>,
    decided: Decided,
}

/// The largest report read back at a start.
const REPORT_BYTES_MAX: u64 = 512;

const fn word(decision: Option<bool>) -> &'static str {
    match decision {
        Some(true) => "ok",
        Some(false) => "err",
        None => "-",
    }
}

impl Report {
    /// At start: waiting, nothing done yet, no restart welcome until a round says so.
    pub const fn new(rev: [u8; 20], role: Role, now_ms: u64) -> Self {
        let decided = match role {
            Role::Primary => Decided::Primary(None),
            Role::Watchdog => Decided::Watchdog(None),
        };
        Self {
            rev,
            role,
            busy: false,
            since_ms: now_ms,
            last: None,
            restart_ok: false,
            overruns: 0,
            failing_since: None,
            decided,
        }
    }

    /// This report after `left`, the line found at the start: its overruns, and since when its
    /// rounds fail, are taken over when the same revision in the same role wrote it. Anything else
    /// is another release's, or not a report: nothing of it counts.
    #[must_use]
    pub fn after(mut self, left: &str) -> Self {
        let words: Vec<&str> = left.trim_end_matches('\n').split(' ').collect();
        let digits = |word: &str| !word.is_empty() && word.bytes().all(|b| b.is_ascii_digit());
        if let ["v3", rev, role, _, _, _, _, _, overruns, failing, ..] = words.as_slice()
            && *rev == sn46_hop::http::hex(&self.rev)
            && *role == self.role.name()
            && digits(overruns)
            && (digits(failing) || *failing == "-")
        {
            self.overruns = overruns.parse().unwrap_or(u32::MAX);
            self.failing_since = failing.parse().ok();
        }
        self
    }

    pub const fn begin(&mut self, now_ms: u64) {
        self.busy = true;
        self.since_ms = now_ms;
    }

    const fn end(&mut self, now_ms: u64, ok: bool, restart_ok: bool) {
        self.busy = false;
        self.since_ms = now_ms;
        self.last = Some((ok, now_ms));
        self.restart_ok = restart_ok;
        self.failing_since = match (ok, self.failing_since) {
            (true, _) => None,
            (false, None) => Some(now_ms),
            (false, since) => since,
        };
    }

    /// A tick of the primary ended: `ok` when no operation failed, and what it decided at its
    /// boundary; `restart_ok` as the caller judged it at the tick's end.
    pub fn tick_end(&mut self, now_ms: u64, tick: &TickReport, restart_ok: bool) {
        debug_assert!(self.role == Role::Primary, "only the primary ticks");
        self.end(now_ms, tick.failures().next().is_none(), restart_ok);
        if let Decided::Primary(held) = self.decided {
            self.decided = Decided::Primary(Boundary::after(held, tick));
        }
    }

    /// A look of the watchdog ended; `boundary` when it was the first past one, with whether
    /// every look since the boundary before went through.
    pub const fn check_end(
        &mut self,
        now_ms: u64,
        ok: bool,
        restart_ok: bool,
        boundary: Option<(u64, bool)>,
    ) {
        debug_assert!(matches!(self.role, Role::Watchdog), "only the watchdog checks");
        self.end(now_ms, ok, restart_ok);
        if let (Decided::Watchdog(_), Some(_)) = (self.decided, boundary) {
            self.decided = Decided::Watchdog(boundary);
        }
    }

    /// A round ran past [`TICK_MAX`]: it failed, and the process is about to exit.
    pub const fn overrun(&mut self, now_ms: u64) {
        self.end(now_ms, false, false);
        self.overruns = self.overruns.saturating_add(1);
    }

    /// The primary's newest boundary, if it decided anything yet.
    pub const fn boundary(&self) -> Option<Boundary> {
        match self.decided {
            Decided::Primary(boundary) => boundary,
            Decided::Watchdog(_) => None,
        }
    }

    pub fn text(&self) -> String {
        let phase = if self.busy { self.role.busy() } else { "wait" };
        let (last, end) = self.last.map_or(("none", 0), |(ok, at)| (word(Some(ok)), at));
        let epoch = |e: Option<u64>| e.map_or_else(|| "-".to_owned(), |e| e.to_string());
        let decided = match self.decided {
            Decided::Primary(b) => format!(
                "{} {} {} {}",
                epoch(b.map(|b| b.epoch)),
                Decision::word(b.and_then(|b| b.close)),
                Decision::word(b.and_then(|b| b.audit)),
                Decision::word(b.and_then(|b| b.send)),
            ),
            Decided::Watchdog(b) => {
                format!("{} {}", epoch(b.map(|(e, _)| e)), word(b.map(|(_, ok)| ok)))
            }
        };
        format!(
            "v3 {} {} {phase} {} {last} {end} {} {} {} {decided}\n",
            sn46_hop::http::hex(&self.rev),
            self.role.name(),
            self.since_ms,
            u8::from(self.restart_ok),
            self.overruns,
            epoch(self.failing_since),
        )
    }
}

/// The watchdog's boundaries: one is decided `ok` when every look since the one before went
/// through, else `err`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Boundaries {
    seen: Option<u64>,
    all_ok: bool,
}

impl Boundaries {
    /// One look: the chain's last epoch block when the look read it, and whether the look went
    /// through. The boundary and its verdict when this is the first look past one.
    pub fn look(&mut self, last_epoch: Option<u64>, ok: bool) -> Option<(u64, bool)> {
        let Some(at) = last_epoch else {
            self.all_ok = false;
            return None;
        };
        let decided = match self.seen {
            Some(seen) if at > seen => Some((at, self.all_ok && ok)),
            _ => None,
        };
        if self.seen.is_none_or(|seen| at > seen) {
            self.seen = Some(at);
            self.all_ok = true;
        }
        self.all_ok &= ok;
        decided
    }
}

/// The report file and the round lock in a runtime directory (systemd's `RuntimeDirectory=`
/// with `RuntimeDirectoryPreserve=restart`, under `/run`: kept over a restart, gone at every
/// stop and every boot, made again at the next start).
#[derive(Debug)]
pub struct RunDir {
    dir: PathBuf,
    lock: std::fs::File,
}

impl RunDir {
    /// Opens (creating) the role's lock file in `dir`.
    pub fn open(dir: &Path, role: Role) -> std::io::Result<Self> {
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join(role.lock_file()))?;
        Ok(Self { dir: dir.to_path_buf(), lock })
    }
    /// Held while a round runs; the updater only tries it, never waits on it.
    pub fn lock(&self) -> std::io::Result<()> {
        self.lock.lock()
    }
    pub fn unlock(&self) -> std::io::Result<()> {
        self.lock.unlock()
    }
    /// The line the process before left, if any.
    fn left(&self) -> Option<String> {
        use std::io::Read as _;
        let file = std::fs::File::open(self.dir.join(REPORT)).ok()?;
        let mut text = String::new();
        file.take(REPORT_BYTES_MAX).read_to_string(&mut text).ok()?;
        Some(text)
    }
    /// Writes the report whole: a temporary file renamed over the old one.
    pub fn write(&self, report: &Report) -> std::io::Result<()> {
        let tmp = self.dir.join(".report.tmp");
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(report.text().as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&tmp, self.dir.join(REPORT))
    }
}

/// The report and the lock of one process; does nothing outside systemd (no
/// `RUNTIME_DIRECTORY`), so dev runs and tests write nothing.
#[derive(Debug)]
pub struct Reporter {
    run: Option<RunDir>,
    report: Report,
}

impl Reporter {
    /// In the first directory of `RUNTIME_DIRECTORY`, when set; the start written at once.
    pub fn from_env(role: Role, now_ms: u64) -> std::io::Result<Self> {
        let dir = std::env::var_os("RUNTIME_DIRECTORY").map(|all| {
            let all = PathBuf::from(all);
            let first = all.to_string_lossy().split(':').next().map(PathBuf::from);
            first.unwrap_or(all)
        });
        Self::open(dir.as_deref(), role, now_ms)
    }

    /// In `dir`, or nowhere; the start written at once, after the line the process before left.
    pub fn open(dir: Option<&Path>, role: Role, now_ms: u64) -> std::io::Result<Self> {
        let run = dir.map(|d| RunDir::open(d, role)).transpose()?;
        let left = run.as_ref().and_then(RunDir::left).unwrap_or_default();
        let reporter = Self { run, report: Report::new(built_rev(), role, now_ms).after(&left) };
        reporter.write()?;
        Ok(reporter)
    }

    fn write(&self) -> std::io::Result<()> {
        self.run.as_ref().map_or(Ok(()), |run| run.write(&self.report))
    }

    /// The report says how the round ended, then the lock is let go.
    fn release(&self) -> std::io::Result<()> {
        let written = self.write();
        let unlocked = self.run.as_ref().map_or(Ok(()), RunDir::unlock);
        written.and(unlocked)
    }

    /// A round starts: the lock is taken, then the report says so.
    pub fn begin(&mut self, now_ms: u64) -> std::io::Result<()> {
        if let Some(run) = &self.run {
            run.lock()?;
        }
        self.report.begin(now_ms);
        self.write()
    }

    /// A tick of the primary ended ([`Report::tick_end`]).
    pub fn tick_end(
        &mut self,
        now_ms: u64,
        tick: &TickReport,
        restart_ok: bool,
    ) -> std::io::Result<()> {
        self.report.tick_end(now_ms, tick, restart_ok);
        self.release()
    }

    /// A look of the watchdog ended ([`Report::check_end`]).
    pub fn check_end(
        &mut self,
        now_ms: u64,
        ok: bool,
        restart_ok: bool,
        boundary: Option<(u64, bool)>,
    ) -> std::io::Result<()> {
        self.report.check_end(now_ms, ok, restart_ok, boundary);
        self.release()
    }

    /// A round ran past [`TICK_MAX`] ([`Report::overrun`]).
    pub fn overrun(&mut self, now_ms: u64) -> std::io::Result<()> {
        self.report.overrun(now_ms);
        self.release()
    }
}
