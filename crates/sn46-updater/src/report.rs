//! The report a signer or watchdog writes (atomically, one line) after every phase change
//! (`sn46_signer::health`). The signer:
//!
//! `v3 <rev> primary <tick|wait> <since_ms> <last> <last_end_ms> <restart_ok> <overruns>
//! <failing_since_ms> <epoch> <close> <audit> <send>`
//!
//! The watchdog:
//!
//! `v3 <rev> watchdog <check|wait> <since_ms> <last> <last_end_ms> <restart_ok> <overruns>
//! <failing_since_ms> <epoch> <watch>`
//!
//! `overruns` counts the ticks of `rev` that ran past their bound (exit 75) since the unit was
//! last stopped: each process takes the count over from the report its predecessor left.
//! `failing_since_ms` is when the first of the rounds that have failed without a break since
//! ended, `-` when the last round went through: the process writes it, so how long `rev` has
//! not ticked does not depend on when a round of the updater looks.
//! `rev` is the 40-hex git revision built in, which a release record's `git_rev` names; a report
//! from another revision never counts for the version being judged. The line starts empty with
//! the process, so the boundary it names was decided by `rev`: `close`, `audit` and `send` are
//! each `ok`, `err` or `-` (not decided: not due, or waiting); `send` may also be `unsent` (the
//! row closed for the epoch is never sent: closed after its send window, or not planned again at
//! a start in mode A; the signer logged `SendFailed`).

use crate::state::Unit;

/// The largest report file read.
pub const REPORT_BYTES_MAX: u64 = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Activity {
    /// A tick (signer) or check (watchdog) runs; the lock is held.
    Busy,
    /// Between ticks or checks.
    Wait,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Ok,
    Err,
}

/// What became of a boundary's row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sent {
    Ok,
    Err,
    /// Never sent, and decided so: the epoch's claims carry. Neither passes nor fails the
    /// boundary (`.scratch/mode-a-cadence`: in mode A one boundary in two or three is so, by
    /// design until that is changed); a later boundary decides.
    Unsent,
}

/// What a unit decided at a boundary. `None` is not decided: the operation was not due, or it
/// waits (for the watermark, a quote, the rate limit).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decided {
    /// The signer: the close of the epoch that ended, its audit, and the send of its row.
    Signer { close: Option<Outcome>, audit: Option<Outcome>, send: Option<Sent> },
    /// The watchdog: whether every look since the boundary before went through.
    Watchdog(Outcome),
}

/// The newest boundary a unit decided anything at (the claim epoch's last block).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Boundary {
    pub epoch: u64,
    pub decided: Decided,
}

impl Boundary {
    /// The boundary as a whole: failed when anything of it failed, passed only when everything
    /// of it is decided `ok`, else not decided yet. An `unsent` row is not `ok`: such a boundary
    /// passes nothing, and fails only by its close or audit.
    pub fn verdict(&self) -> Option<Outcome> {
        let parts = match self.decided {
            Decided::Signer { close, audit, send } => {
                let send = match send {
                    Some(Sent::Ok) => Some(Outcome::Ok),
                    Some(Sent::Err) => Some(Outcome::Err),
                    Some(Sent::Unsent) | None => None,
                };
                [close, audit, send]
            }
            Decided::Watchdog(watch) => [Some(watch); 3],
        };
        if parts.contains(&Some(Outcome::Err)) {
            return Some(Outcome::Err);
        }
        parts.iter().all(|p| *p == Some(Outcome::Ok)).then_some(Outcome::Ok)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    pub rev: [u8; 20],
    pub unit: Unit,
    pub activity: Activity,
    pub phase_since_ms: u64,
    /// The last tick or check, and when it ended; `None` before the first.
    pub last: Option<(Outcome, u64)>,
    pub restart_ok: bool,
    /// Ticks of `rev` past their bound since the unit was last stopped.
    pub overruns: u32,
    /// When the first of the rounds failing without a break ended; `None` when the last round
    /// went through.
    pub failing_since_ms: Option<u64>,
    /// The newest boundary this process decided anything at.
    pub boundary: Option<Boundary>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the report does not parse")]
pub struct ReportError;

fn outcome(s: &str) -> Option<Outcome> {
    match s {
        "ok" => Some(Outcome::Ok),
        "err" => Some(Outcome::Err),
        _ => None,
    }
}

fn digits(s: &str) -> Option<u64> {
    (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())).then_some(())?;
    s.parse().ok()
}

/// `ok`, `err`, or `-` for not decided.
fn decision(s: &str) -> Option<Option<Outcome>> {
    if s == "-" { Some(None) } else { outcome(s).map(Some) }
}

/// A send: `ok`, `err`, `unsent`, or `-` for not decided.
fn sent(s: &str) -> Option<Option<Sent>> {
    match s {
        "unsent" => Some(Some(Sent::Unsent)),
        _ => decision(s).map(|d| {
            d.map(|o| match o {
                Outcome::Ok => Sent::Ok,
                Outcome::Err => Sent::Err,
            })
        }),
    }
}

/// The words after `restart_ok`, by unit: the epoch and what was decided at it.
fn boundary(unit: Unit, words: &[&str]) -> Result<Option<Boundary>, ReportError> {
    let (epoch, decided) = match (unit, words) {
        (Unit::Signer, ["-", "-", "-", "-"]) | (Unit::Watchdog, ["-", "-"]) => return Ok(None),
        (Unit::Signer, [epoch, close, audit, send]) => {
            let part = |s: &str| decision(s).ok_or(ReportError);
            let (close, audit) = (part(close)?, part(audit)?);
            let send = sent(send).ok_or(ReportError)?;
            if close.or(audit).is_none() && send.is_none() {
                // An epoch is named only once something of it is decided.
                return Err(ReportError);
            }
            (epoch, Decided::Signer { close, audit, send })
        }
        (Unit::Watchdog, [epoch, watch]) => {
            (epoch, Decided::Watchdog(outcome(watch).ok_or(ReportError)?))
        }
        _ => return Err(ReportError),
    };
    Ok(Some(Boundary { epoch: digits(epoch).ok_or(ReportError)?, decided }))
}

impl Report {
    /// Strict: one line, the fields of the role, the phase spelling of the role (`tick` for the
    /// primary, `check` for the watchdog).
    pub fn parse(text: &str) -> Result<Self, ReportError> {
        let line = text.strip_suffix('\n').unwrap_or(text);
        let w: Vec<&str> = line.split(' ').collect();
        let [
            "v3",
            rev,
            role,
            phase,
            since,
            last,
            last_end,
            restart_ok,
            overruns,
            failing,
            decided @ ..,
        ] = w.as_slice()
        else {
            return Err(ReportError);
        };
        let rev = sn46_hop::http::unhex::<20>(rev.as_bytes()).ok_or(ReportError)?;
        let unit = Unit::ALL.into_iter().find(|u| u.role() == *role).ok_or(ReportError)?;
        let activity = match (*phase, unit) {
            ("wait", _) => Activity::Wait,
            ("tick", Unit::Signer) | ("check", Unit::Watchdog) => Activity::Busy,
            _ => return Err(ReportError),
        };
        let last_end = digits(last_end).ok_or(ReportError)?;
        let last = match *last {
            "none" => None,
            "ok" => Some((Outcome::Ok, last_end)),
            "err" => Some((Outcome::Err, last_end)),
            _ => return Err(ReportError),
        };
        let restart_ok = match *restart_ok {
            "0" => false,
            "1" => true,
            _ => return Err(ReportError),
        };
        let boundary = boundary(unit, decided)?;
        let phase_since_ms = digits(since).ok_or(ReportError)?;
        let overruns = digits(overruns).and_then(|n| u32::try_from(n).ok()).ok_or(ReportError)?;
        let failing_since_ms = match (*failing, last) {
            ("-", None | Some((Outcome::Ok, _))) => None,
            // Rounds fail since then: the last one failed, and not before they began to.
            (at, Some((Outcome::Err, end))) => {
                Some(digits(at).filter(|at| *at <= end).ok_or(ReportError)?)
            }
            // Taken over from the process before, which ended while its rounds failed.
            (at, None) => Some(digits(at).ok_or(ReportError)?),
            (_, Some((Outcome::Ok, _))) => return Err(ReportError),
        };
        let report = Self {
            rev,
            unit,
            activity,
            phase_since_ms,
            last,
            restart_ok,
            overruns,
            failing_since_ms,
            boundary,
        };
        debug_assert!(report.unit.role() == *role);
        Ok(report)
    }

    /// The newest moment the report speaks for.
    pub fn latest_ms(&self) -> u64 {
        self.phase_since_ms.max(self.last.map_or(0, |(_, at)| at))
    }

    /// For how long the unit's rounds have failed without a break, as far as the report says.
    pub fn failing_ms(&self) -> u64 {
        self.failing_since_ms.map_or(0, |since| self.latest_ms().saturating_sub(since))
    }

    /// Written within the last `max_age_ms` (as far as the report says).
    pub fn fresh(&self, now_ms: u64, max_age_ms: u64) -> bool {
        now_ms.saturating_sub(self.latest_ms()) <= max_age_ms
    }
}
