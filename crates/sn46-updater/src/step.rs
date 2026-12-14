//! The one transition: [`step`]`(state, local, probes) -> (state, effect)`.
//!
//! `local` holds the cheap facts the driver reads again before every step (reports, links,
//! installed versions, the clock, the snapshot fetched at the start of the round). `probes` holds
//! the results of the effects performed so far this round (a verify, a download, a preflight, the
//! lock, a restart); they are not persisted, so a round resumed after a crash asks for them again
//! and reaches the same decision. A step asks for at most one effect; the driver persists the
//! returned state before performing it.
//!
//! The rules (issue 13 section 2):
//! - Revocations are sticky; a failed version is never a target again; nothing below the highest
//!   version seen eligible that still is eligible is installed as an update.
//! - An update needs the snapshot, a newer eligible release whose `not_before` plus this host's
//!   spread passed, its binaries fetched and verified, preflight ok, and the unit's lock. Every
//!   restart an update makes, of either unit, first or resumed, needs a fresh report from the
//!   revision it leaves saying `wait` and `restart_ok 1`; a unit systemd holds as failed (it could
//!   not start) has nothing to interrupt and needs none. The version's preflight passed in the
//!   round of the restart: a switch resumed in a later round checks today's config again.
//! - A restart is written down before it is made. A round that died after it finds, at the next,
//!   either the new revision's report (it is judged) or, from then on, nothing: the unit has the
//!   start deadline from the restart to say something, then the version is left. A unit systemd
//!   started onto the moved link before any restart was asked (a reboot, a crash of the round, the
//!   unit's own restart) gets the same deadline, from when its silence is first seen.
//! - A switch or a judging goes on only with units that are managed now: one the operator disabled
//!   since is skipped for the next, never restarted, and its silence judges nothing.
//! - A rollback waits only on the lock (and, for the watchdog, on a `restart_ok 0` said after a
//!   check that went through). Its targets are tried in order; one that fails to fetch, verify,
//!   read the data format or pass preflight is dropped and the next tried in the same round. None
//!   left: `Stuck`.
//! - The data format floor is the generation of the newest version that may have run here. It is
//!   read from an adopted install before anything replaces it, and rises as soon as `current` names
//!   a version (from then systemd starts it, whether or not the updater lives to see it), never
//!   before: nothing is rolled below what may have been written, and a switch whose link never
//!   moved leaves the floor alone.
//! - `updater/previous`, which the fallback unit runs as root, never names a revoked version, and
//!   an updater is switched to only once the one it replaces is linked there (or was revoked).
//! - Probation ends well only on a boundary the judged revision decided whole: its close, its audit
//!   and the send of its row all `ok`, for an epoch after the restart. Anything of it `err` fails
//!   the version; a close that waits or a send held by the rate limit decides nothing, nor does a
//!   row the signer gave up as `unsent` (logged there; mode A leaves some rows so by design), and a
//!   version that decides no boundary by the absolute deadline is rolled back.
//! - A judged version whose rounds fail without a break for longer than `FAILING_MAX_MS` is failed.
//!   Its own report says since when, so a blip between two rounds of the updater, or one a round
//!   happens to see, fails nothing.
//! - Every binary runs (formats, preflight, self-test, restart) only after its digest verified in
//!   this round.

use std::collections::{BTreeMap, BTreeSet};

use sn46_types::ids::UnixSecs;
use sn46_types::release::{Due, ReleaseRecord, Verified};

use crate::report::{Activity, Boundary, Decided, Outcome, Report};
use crate::state::{Blocked, Judging, Kind, Passed, Phase, Stage, State, StuckWhy, Switch, Unit};
use crate::{
    BOUNDARY_DEADLINE_MS, FAILING_MAX_MS, REPORT_SLACK_MS, SILENT_MS, START_DEADLINE_MS,
    STRIKES_MAX, STUCK_RETRY_MS, SWITCH_ATTEMPTS_MAX,
};

/// An installed version: its directory holds binaries and a meta file that parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Installed {
    pub version: u32,
    pub rev: [u8; 20],
}

/// The facts read before every step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Local {
    pub now_ms: u64,
    /// The managed units, in restart order (signer first).
    pub units: Vec<Unit>,
    /// Each unit's report, by [`Unit::index`].
    pub reports: [Option<Report>; 2],
    /// Whether systemd holds each unit as failed, by [`Unit::index`].
    pub failed: [bool; 2],
    /// Ascending by version.
    pub installed: Vec<Installed>,
    /// The version `install_dir/current` points at.
    pub current_link: Option<u32>,
    pub updater_link: Option<u32>,
    pub updater_previous_link: Option<u32>,
    /// The version the fallback unit restored the updater away from.
    pub updater_restored: Option<u32>,
    /// The newest mtime of the configs a preflight reads.
    pub config_mtime: u64,
    pub spread_offset_secs: u64,
    /// `--now`: not_before and the spread are skipped, no other rule.
    pub now_flag: bool,
    /// The absolute end of a probation, from the restart ([`crate::PROBATION_DEADLINE_MS`], or
    /// the config's shorter one).
    pub probation_max_ms: u64,
    /// Root-signed records of our component and build; `None` when the snapshot could not be
    /// fetched or parsed.
    pub snapshot: Option<Verified>,
}

impl Local {
    /// No facts at all, at `now_ms` (the self-test's dry step).
    pub fn empty(now_ms: u64) -> Self {
        Self {
            now_ms,
            units: Vec::new(),
            reports: [None, None],
            failed: [false, false],
            installed: Vec::new(),
            current_link: None,
            updater_link: None,
            updater_previous_link: None,
            updater_restored: None,
            config_mtime: 0,
            spread_offset_secs: 0,
            now_flag: false,
            probation_max_ms: crate::PROBATION_DEADLINE_MS,
            snapshot: None,
        }
    }
    fn report(&self, unit: Unit) -> Option<&Report> {
        self.reports.get(unit.index()).and_then(Option::as_ref)
    }
    fn is_failed(&self, unit: Unit) -> bool {
        self.failed.get(unit.index()).copied().unwrap_or(false)
    }
    fn rev_of(&self, v: u32) -> Option<[u8; 20]> {
        self.installed
            .iter()
            .find(|i| i.version == v)
            .map(|i| i.rev)
            .or_else(|| self.record(v).map(|r| *r.git_rev()))
    }
    /// Whether `rev` is a revision a unit may run until it is switched to `to`: of a version known
    /// here (installed, or in the snapshot), not `to`'s. Not only `from`'s: a unit the operator
    /// manages anew may still run a version older than the one the switch leaves (Codex pass 5).
    fn leaves_for(&self, rev: [u8; 20], to: u32) -> bool {
        let known = self.installed.iter().any(|i| i.rev == rev)
            || self
                .snapshot
                .as_ref()
                .is_some_and(|s| s.records().iter().any(|r| *r.git_rev() == rev));
        known && self.rev_of(to) != Some(rev)
    }
    fn is_installed(&self, v: u32) -> bool {
        self.installed.iter().any(|i| i.version == v)
    }
    fn record(&self, v: u32) -> Option<&ReleaseRecord> {
        self.snapshot.as_ref()?.release(v)
    }
    fn now_secs(&self) -> UnixSecs {
        UnixSecs::new(u32::try_from(self.now_ms / 1000).unwrap_or(u32::MAX))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockSeen {
    Taken,
    Busy,
    Absent,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Preflight {
    Ok,
    /// Exit 78: this host's config does not fit the version.
    Blocked,
    Failed,
}

/// Results of this round's effects.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Probes {
    pub verified: BTreeMap<u32, bool>,
    pub downloaded: BTreeMap<u32, bool>,
    /// `--formats`; `None` when it did not run or print a number.
    pub formats: BTreeMap<u32, Option<u32>>,
    pub preflight: BTreeMap<u32, Preflight>,
    /// By [`Unit::index`]; cleared after a restart of the unit.
    pub lock: [Option<LockSeen>; 2],
    pub linked: BTreeMap<u32, bool>,
    /// By (unit index, version).
    pub restarted: BTreeMap<(usize, u32), bool>,
    pub self_test: BTreeMap<u32, bool>,
    pub updater_linked: Option<bool>,
    /// What `updater/previous` was asked to name this round (`None`: to be removed). Whether
    /// it does is read from the link, never taken from here.
    pub fallback: BTreeSet<Option<u32>>,
    pub pruned: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// Check an installed version's binaries against its meta file.
    Verify(u32),
    /// Fetch `SHA256SUMS` and the tarball, check both, unpack, write the meta file.
    Download(ReleaseRecord),
    Formats(u32),
    Preflight(u32),
    TryLock(Unit),
    /// Point `install_dir/current` at the version.
    Link(u32),
    Restart(Unit),
    SelfTest(u32),
    /// Point `updater/previous`, the updater the fallback unit runs, at the version; `None`
    /// removes the link.
    UpdaterFallback(Option<u32>),
    LinkUpdater(u32),
    Prune(Vec<u32>),
    /// Nothing more this round.
    Done,
}

/// For the log; never steers anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Note {
    Installed { from: u32, to: u32 },
    RolledBack { from: u32, to: u32 },
    Refused { version: u32, why: &'static str },
    Deferred { to: u32, why: &'static str },
    Stuck { version: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Out {
    pub state: State,
    pub effect: Effect,
    pub notes: Vec<Note>,
}

struct Cx<'a> {
    s: State,
    local: &'a Local,
    probes: &'a Probes,
    notes: Vec<Note>,
}

impl Cx<'_> {
    fn eligible(&self, v: u32) -> bool {
        v != 0
            && !self.s.is_failed(v)
            && !self.s.is_revoked(v)
            && !self.s.is_blocked(v, self.local.config_mtime)
    }
    fn note(&mut self, n: Note) {
        if !self.notes.contains(&n) {
            self.notes.push(n);
        }
    }
    fn first_unit(&self) -> Option<Unit> {
        self.local.units.first().copied()
    }
}

/// The one transition.
pub fn step(state: &State, local: &Local, probes: &Probes) -> Out {
    let mut cx = Cx { s: state.clone(), local, probes, notes: Vec::new() };
    raise_floor(&mut cx);
    absorb_snapshot(&mut cx);
    revocation(&mut cx);
    if let Some(effect) = revoked_fallback(&cx) {
        return Out { state: cx.s, effect, notes: cx.notes };
    }
    let effect = match cx.s.phase.clone() {
        Phase::Steady { current } => steady(&mut cx, current),
        Phase::Switching(w) => switching(&mut cx, w),
        Phase::Judging(j) => judging(&mut cx, j),
        Phase::RollingBack { bad, targets } => rolling_back(&mut cx, bad, targets),
        Phase::Stuck { current, since_ms, .. } => stuck(&mut cx, current, since_ms),
    };
    debug_assert!(cx.s.failed.iter().all(|v| *v != 0));
    debug_assert!(!matches!(&cx.s.phase, Phase::Switching(w) if w.to == 0));
    Out { state: cx.s, effect, notes: cx.notes }
}

/// The floor follows the link, before anything else is decided: once `current` names the
/// version being switched to, that version may have run and written its data format, whether
/// the round that moved the link lived to restart the unit or systemd started it meanwhile. A
/// revocation or a failure seen in this same step then rolls back only to what reads it.
fn raise_floor(cx: &mut Cx<'_>) {
    if let Phase::Switching(w) = cx.s.phase
        && cx.local.current_link == Some(w.to)
    {
        cx.s.formats = cx.s.formats.max(w.formats);
    }
}

/// New revocations become sticky; every eligible release is remembered as seen (the highest
/// [`crate::state::SEEN_MAX`]), not only the newest: records are signed one by one, so a later
/// snapshot may revoke the newest and leave out the next, and the next must still hold.
fn absorb_snapshot(cx: &mut Cx<'_>) {
    let Some(records) = cx.local.snapshot.as_ref() else { return };
    for v in records.revoked() {
        cx.s.add_revoked(v);
    }
    let due = Due::At { now: cx.local.now_secs(), delay_secs: 0 };
    let eligible: Vec<u32> = records
        .records()
        .iter()
        .map(|r| r.version())
        .filter(|v| records.newest(due, |r| r == *v && cx.eligible(r)).is_some())
        .collect();
    for v in eligible {
        cx.s.add_seen(v);
    }
}

/// The version the phase runs or moves to was revoked: leave it.
fn revocation(cx: &mut Cx<'_>) {
    let (bad, fallback) = match &cx.s.phase {
        Phase::Steady { current } => (*current, cx.s.previous),
        Phase::Switching(w) => (w.to, fallback(w.kind, w.from, cx.s.previous)),
        Phase::Judging(j) => (j.to, fallback(j.kind, j.from, cx.s.previous)),
        Phase::RollingBack { .. } | Phase::Stuck { .. } => return,
    };
    if bad == 0 || !cx.s.is_revoked(bad) {
        return;
    }
    if let Phase::Switching(w) = cx.s.phase
        && untouched(cx, w)
    {
        cx.note(Note::Refused { version: w.to, why: "revoked before the switch" });
        cx.s.phase = Phase::Steady { current: w.from };
        return;
    }
    enter_rollback(cx, bad, fallback, "revoked");
}

/// In every phase: a revoked version is not left as the updater the fallback unit would run.
fn revoked_fallback(cx: &Cx<'_>) -> Option<Effect> {
    let named = cx.local.updater_previous_link?;
    let asked = cx.probes.fallback.contains(&None);
    (cx.s.is_revoked(named) && !asked).then_some(Effect::UpdaterFallback(None))
}

/// An update whose link was never moved: `from` still runs, nothing to roll back.
fn untouched(cx: &Cx<'_>, w: Switch) -> bool {
    w.kind == Kind::Update
        && cx.first_unit() == Some(w.unit)
        && cx.local.current_link == Some(w.from).filter(|v| *v != 0)
}

/// The known-good version to go back to: the one an update left, else `previous`.
const fn fallback(kind: Kind, from: u32, previous: u32) -> u32 {
    match kind {
        Kind::Update => from,
        Kind::Rollback => previous,
    }
}

fn enter_rollback(cx: &mut Cx<'_>, bad: u32, fallback: u32, why: &'static str) {
    debug_assert!(bad != 0);
    if !cx.s.is_revoked(bad) {
        cx.s.add_failed(bad);
    }
    cx.note(Note::Refused { version: bad, why });
    let targets = targets(cx, bad, fallback);
    cx.s.phase = Phase::RollingBack { bad, targets };
}

/// Leaves `bad` in this same round: the first target is tried at once.
fn roll_back_now(cx: &mut Cx<'_>, bad: u32, fallback: u32, why: &'static str) -> Effect {
    enter_rollback(cx, bad, fallback, why);
    match cx.s.phase.clone() {
        Phase::RollingBack { bad, targets } => rolling_back(cx, bad, targets),
        _ => Effect::Done,
    }
}

/// Rollback targets in order: the known-good fallback, the newest eligible installed version
/// that was published here (seen eligible, or due in this snapshot: never one the installer
/// staged ahead of its publication), the newest eligible release in the snapshot. Never `bad`,
/// a failed or a revoked version.
fn targets(cx: &Cx<'_>, bad: u32, fallback: u32) -> Vec<u32> {
    let ok = |v: u32| v != bad && cx.eligible(v);
    let due = Due::At { now: cx.local.now_secs(), delay_secs: 0 };
    let published = |v: u32| {
        cx.s.seen.contains(&v)
            || cx.local.snapshot.as_ref().is_some_and(|s| s.newest(due, |r| r == v).is_some())
    };
    let mut out = Vec::with_capacity(crate::state::TARGETS_MAX);
    if ok(fallback) && cx.local.is_installed(fallback) {
        out.push(fallback);
    }
    let mut installed = cx.local.installed.iter().rev().map(|i| i.version);
    if let Some(v) = installed.find(|v| ok(*v) && !out.contains(v) && published(*v)) {
        out.push(v);
    }
    if let Some(records) = cx.local.snapshot.as_ref()
        && let Some(r) = records.newest(due, |v| ok(v) && !out.contains(&v))
    {
        out.push(r.version());
    }
    debug_assert!(out.len() <= crate::state::TARGETS_MAX);
    debug_assert!(out.iter().all(|v| *v != bad));
    out
}

/// Whether the data format floor stands.
enum Floor {
    Need(Effect),
    Known,
    /// The running version's binaries do not verify, or its `--formats` gives no generation.
    Unknown,
}

/// The floor of an install the updater adopted (a first run finds `current` set by the
/// installer): the generation the running version writes, read from it before anything may
/// replace it. Unknown, nothing replaces it: an older reader over newer data pays wrongly.
fn floor(cx: &mut Cx<'_>) -> Floor {
    let running = cx.s.running();
    if cx.s.formats != 0 || running == 0 {
        return Floor::Known;
    }
    match cx.probes.verified.get(&running) {
        None => return Floor::Need(Effect::Verify(running)),
        Some(false) => return Floor::Unknown,
        Some(true) => {}
    }
    match cx.probes.formats.get(&running).copied() {
        None => Floor::Need(Effect::Formats(running)),
        Some(Some(n)) if n != 0 => {
            cx.s.formats = n;
            Floor::Known
        }
        Some(_) => Floor::Unknown,
    }
}

/// What a version still needs before it may be switched to.
enum Prep {
    Need(Effect),
    Drop(&'static str),
    Ready,
}

/// Installed and verified (or downloaded), its data format readable, its preflight passed.
fn prepare(cx: &mut Cx<'_>, v: u32) -> Prep {
    match floor(cx) {
        Floor::Need(e) => return Prep::Need(e),
        Floor::Unknown => return Prep::Drop("the running release's data format is unknown"),
        Floor::Known => {}
    }
    let p = cx.probes;
    let installed = cx.local.is_installed(v);
    // A download is verified again in place, like any installed version.
    match (p.verified.get(&v), p.downloaded.get(&v), cx.local.record(v)) {
        (Some(true), _, _) => {}
        (None, _, _) if installed => return Prep::Need(Effect::Verify(v)),
        (_, None, Some(r)) => return Prep::Need(Effect::Download(r.clone())),
        (_, Some(false), _) => return Prep::Drop("download failed"),
        (_, Some(true), _) | (Some(false), None, None) => {
            return Prep::Drop("digest does not verify");
        }
        (None, None, None) => return Prep::Drop("not installed and not in the snapshot"),
    }
    match p.formats.get(&v) {
        None => return Prep::Need(Effect::Formats(v)),
        Some(None) => return Prep::Drop("--formats failed"),
        Some(Some(n)) if *n < cx.s.formats => return Prep::Drop("reads an older data format"),
        Some(Some(_)) => {}
    }
    match p.preflight.get(&v) {
        None => Prep::Need(Effect::Preflight(v)),
        Some(Preflight::Failed) => Prep::Drop("preflight failed"),
        Some(Preflight::Blocked) => {
            cx.s.add_blocked(Blocked { version: v, config_mtime: cx.local.config_mtime });
            Prep::Drop("blocked-config")
        }
        Some(Preflight::Ok) => Prep::Ready,
    }
}

fn steady(cx: &mut Cx<'_>, current: u32) -> Effect {
    blocked_alarms(cx, current);
    // An adopted install's floor is read while it still runs well, not when it must be left.
    match floor(cx) {
        Floor::Need(e) => return e,
        Floor::Unknown => {
            let why = "its data format cannot be read: nothing can replace it";
            cx.note(Note::Refused { version: current, why });
        }
        Floor::Known => {}
    }
    let found = update_candidate(cx, current);
    let (Some(unit), Some(candidate)) = (cx.first_unit(), found) else {
        return self_update(cx, current, found);
    };
    match prepare(cx, candidate) {
        Prep::Need(e) => return e,
        Prep::Drop(why) => {
            cx.note(Note::Refused { version: candidate, why });
            return self_update(cx, current, found);
        }
        Prep::Ready => {}
    }
    if let Err(why) = update_gate(cx, unit, current, candidate) {
        cx.note(Note::Deferred { to: candidate, why });
        return self_update(cx, current, found);
    }
    match cx.probes.lock.get(unit.index()).copied().flatten() {
        None => return Effect::TryLock(unit),
        Some(LockSeen::Taken) => {}
        // No lock file: the unit never ran here, or it failed and its runtime directory went.
        Some(LockSeen::Absent) if current == 0 || cx.local.is_failed(unit) => {}
        Some(_) => {
            cx.note(Note::Deferred { to: candidate, why: "the unit's lock is busy" });
            return self_update(cx, current, found);
        }
    }
    let w = Switch {
        from: current,
        to: candidate,
        kind: Kind::Update,
        attempts: 0,
        started_ms: cx.local.now_ms,
        asked_ms: 0,
        formats: formats_of(cx, candidate),
        unit,
        passed: Passed::NONE,
    };
    cx.s.phase = Phase::Switching(w);
    switching(cx, w)
}

/// The generation `v` writes, as its `--formats` said this round (a prepared version's did); the
/// floor when it did not: never below what is known.
fn formats_of(cx: &Cx<'_>, v: u32) -> u32 {
    cx.probes.formats.get(&v).copied().flatten().unwrap_or(0).max(cx.s.formats)
}

/// Every round a version blocked by this host's config is named, while it is newer.
fn blocked_alarms(cx: &mut Cx<'_>, current: u32) {
    let blocked: Vec<u32> =
        cx.s.blocked
            .iter()
            .filter(|b| b.version > current && b.config_mtime == cx.local.config_mtime)
            .map(|b| b.version)
            .collect();
    for version in blocked {
        cx.note(Note::Refused { version, why: "blocked-config" });
    }
}

/// The newest eligible release above `current` whose time came for this host, and not below
/// the highest version seen eligible that still is: when the newest one seen was revoked (or
/// failed, or is blocked here), the next one seen still holds against an older snapshot played
/// again.
fn update_candidate(cx: &Cx<'_>, current: u32) -> Option<u32> {
    let records = cx.local.snapshot.as_ref()?;
    let due = if cx.local.now_flag {
        Due::Any
    } else {
        Due::At { now: cx.local.now_secs(), delay_secs: cx.local.spread_offset_secs }
    };
    let r = records.newest(due, |v| v > current && cx.eligible(v))?;
    let highest = cx.s.seen.iter().rev().copied().find(|v| cx.eligible(*v));
    if highest.is_some_and(|highest| r.version() < highest) {
        return None;
    }
    debug_assert!(r.version() > current);
    Some(r.version())
}

/// A unit is restarted for an update to `to` only between ticks, away from a boundary, on a fresh
/// report from the revision it leaves (any known one but `to`'s). None is needed before the first
/// install, nor from a unit systemd holds as failed: it exited at a start it could not make (a
/// runtime this release was not made for exits 78 before any report) and stays down, so nothing
/// is interrupted, and the release that can start must be able to reach it.
fn update_gate(cx: &Cx<'_>, unit: Unit, current: u32, to: u32) -> Result<(), &'static str> {
    if cx.local.is_failed(unit) {
        return Ok(());
    }
    let Some(r) = cx.local.report(unit) else {
        return if current == 0 { Ok(()) } else { Err("no report from the unit") };
    };
    if r.activity == Activity::Busy {
        return Err("the unit is in a tick");
    }
    if !r.restart_ok {
        return Err("a boundary is near (restart_ok 0)");
    }
    if current != 0 && !r.fresh(cx.local.now_ms, REPORT_SLACK_MS) {
        return Err("the report is stale");
    }
    if current != 0 && !cx.local.leaves_for(r.rev, to) {
        return Err("the report is from another revision");
    }
    Ok(())
}

/// The switch with a unit that is managed now. One the operator disabled or took out of the
/// config since the switch began is never restarted: the next managed unit `to` has not passed
/// on takes its place. With none left, the switch ends where the units before it left it (every
/// managed one passed on `to`); an update no unit took and whose link never moved is given up;
/// anything else waits for a unit.
fn managed(cx: &mut Cx<'_>, w: Switch) -> Option<Switch> {
    if cx.local.units.contains(&w.unit) {
        return Some(w);
    }
    if let Some(unit) = next_unit(cx, w.passed) {
        let next = Switch { unit, attempts: 0, asked_ms: 0, ..w };
        cx.s.phase = Phase::Switching(next);
        return Some(next);
    }
    let why = "its unit is no longer managed";
    if !cx.local.units.is_empty() {
        settled(cx, w.from, w.to, w.kind);
    } else if w.kind == Kind::Update && cx.local.current_link == Some(w.from).filter(|v| *v != 0) {
        cx.note(Note::Refused { version: w.to, why });
        cx.s.phase = Phase::Steady { current: w.from };
    } else {
        cx.note(Note::Deferred { to: w.to, why });
    }
    None
}

/// Today's preflight of the version a restart would start: a switch resumed in a later round
/// (the lock was busy, a restart failed, the watchdog's turn came) meets the config and keys of
/// now, not those its first round checked.
fn preflight_now(cx: &mut Cx<'_>, w: Switch) -> Result<(), Effect> {
    match cx.probes.preflight.get(&w.to) {
        None => Err(Effect::Preflight(w.to)),
        Some(Preflight::Ok) => Ok(()),
        Some(Preflight::Failed) => Err(switch_failed_hard(cx, w, "preflight failed")),
        Some(Preflight::Blocked) if untouched(cx, w) => {
            cx.s.add_blocked(Blocked { version: w.to, config_mtime: cx.local.config_mtime });
            cx.note(Note::Refused { version: w.to, why: "blocked-config" });
            cx.s.phase = Phase::Steady { current: w.from };
            Err(Effect::Done)
        }
        Some(Preflight::Blocked) => Err(switch_failed_hard(cx, w, "blocked-config")),
    }
}

/// Whether the unit still speaks, freshly, for the revision the switch leaves.
fn old_speaks(cx: &Cx<'_>, w: Switch, report: Option<Report>) -> bool {
    report.is_some_and(|r| {
        cx.local.leaves_for(r.rev, w.to) && r.fresh(cx.local.now_ms, REPORT_SLACK_MS)
    })
}

/// A restart asked for in an earlier round, whose result that round did not live to write
/// down, or a start of `to` nobody asked for (the link had moved), on a unit that no longer
/// speaks for the revision it left: the version may be hanging in its start or exiting before
/// its first report, and an automatically restarted unit is never one systemd holds as failed.
/// It has the start deadline, from the restart or from when the silence was first seen, to
/// report; then it is left like any version that does not start.
fn restart_unanswered(cx: &Cx<'_>, w: Switch, report: Option<Report>) -> bool {
    w.asked_ms != 0
        && cx.local.current_link == Some(w.to)
        && !old_speaks(cx, w, report)
        && cx.local.now_ms > w.asked_ms.saturating_add(START_DEADLINE_MS)
}

fn switching(cx: &mut Cx<'_>, w: Switch) -> Effect {
    debug_assert!(w.to != 0 && w.to != w.from);
    debug_assert!(w.attempts < SWITCH_ATTEMPTS_MAX);
    let Some(w) = managed(cx, w) else { return Effect::Done };
    let rev_to = cx.local.rev_of(w.to);
    let report = cx.local.report(w.unit).copied();
    match cx.probes.verified.get(&w.to).copied() {
        None => return Effect::Verify(w.to),
        Some(false) => return switch_failed_hard(cx, w, "digest does not verify"),
        Some(true) => {}
    }
    let formats = match cx.probes.formats.get(&w.to).copied() {
        None => return Effect::Formats(w.to),
        Some(Some(n)) if n >= cx.s.formats => n,
        Some(_) => return switch_failed_hard(cx, w, "reads an older data format"),
    };
    if let (Some(r), Some(rev)) = (report, rev_to)
        && r.rev == rev
        && r.latest_ms() > w.started_ms
        && cx.local.current_link == Some(w.to)
        && !cx.probes.restarted.contains_key(&(w.unit.index(), w.to))
    {
        // Resumed after a crash that followed the restart: the new revision already runs.
        return enter_judging(cx, w, formats);
    }
    // The restart this round made is judged before the gate is asked again: the unit it would
    // ask about is the new one by now.
    match cx.probes.restarted.get(&(w.unit.index(), w.to)) {
        None => {}
        Some(true) => return enter_judging(cx, w, formats),
        Some(false) => return attempt_failed(cx, w),
    }
    if let Err(why) = restart_gate(cx, w, report) {
        return gate_refused(cx, w, report, why);
    }
    if let Err(effect) = preflight_now(cx, w) {
        return effect;
    }
    match cx.probes.lock.get(w.unit.index()).copied().flatten() {
        None => return Effect::TryLock(w.unit),
        Some(LockSeen::Taken | LockSeen::Absent) => {}
        Some(LockSeen::Busy | LockSeen::Error) => {
            cx.note(Note::Deferred { to: w.to, why: "the unit's lock is busy" });
            return Effect::Done;
        }
    }
    // The generation as read this round, should it be above the one the switch began with.
    let w = Switch { formats: w.formats.max(formats), ..w };
    if cx.local.current_link != Some(w.to) {
        return match cx.probes.linked.get(&w.to) {
            None => {
                cx.s.phase = Phase::Switching(w);
                Effect::Link(w.to)
            }
            Some(_) => attempt_failed(cx, w),
        };
    }
    // Written down before it is made: the state is persisted ahead of the effect.
    cx.s.phase = Phase::Switching(Switch { asked_ms: cx.local.now_ms, ..w });
    Effect::Restart(w.unit)
}

/// The gate refused the restart: the start deadline is started, stopped or enforced, and the
/// switch waits.
fn gate_refused(cx: &mut Cx<'_>, w: Switch, report: Option<Report>, why: &'static str) -> Effect {
    let spoke_since = |r: &Report| cx.local.leaves_for(r.rev, w.to) && r.latest_ms() > w.asked_ms;
    if w.asked_ms != 0 && report.is_some_and(|r| spoke_since(&r)) {
        // The revision left spoke again after the start deadline began, if only in a report
        // already stale when read (checks longer than the slack, read late in each): nothing
        // started `to`. The deadline is off until it falls silent again (Codex passes 4, 5).
        cx.s.phase = Phase::Switching(Switch { asked_ms: 0, ..w });
        cx.note(Note::Deferred { to: w.to, why });
        return Effect::Done;
    }
    if w.asked_ms == 0 && cx.local.current_link == Some(w.to) && !old_speaks(cx, w, report) {
        // Started onto `to` without this updater asking (a reboot or an updater crash after
        // the link moved, the unit's own restart): its start deadline runs from now.
        cx.s.phase = Phase::Switching(Switch { asked_ms: cx.local.now_ms, ..w });
        cx.note(Note::Deferred { to: w.to, why });
        return Effect::Done;
    }
    if restart_unanswered(cx, w, report) {
        let back = fallback(w.kind, w.from, cx.s.previous);
        return roll_back_now(cx, w.to, back, "no report after its restart");
    }
    cx.note(Note::Deferred { to: w.to, why });
    Effect::Done
}

/// An update's restart, the first or a resumed one, the signer's or the watchdog's after it,
/// passes the gate of any update ([`update_gate`]). A rollback waits on nothing but the lock,
/// except that a watchdog whose last check went through and which says `restart_ok 0` is left
/// alone: it may be about to write the burn row. A `0` after a failed check says nothing (a check
/// that fails does not know where the boundary is, and a watchdog that only ever fails would
/// veto its own rollback for ever).
fn restart_gate(cx: &Cx<'_>, w: Switch, report: Option<Report>) -> Result<(), &'static str> {
    if w.kind == Kind::Update {
        return update_gate(cx, w.unit, w.from, w.to);
    }
    let Some(r) = report.filter(|r| r.fresh(cx.local.now_ms, REPORT_SLACK_MS)) else {
        return Ok(());
    };
    let checked = matches!(r.last, Some((Outcome::Ok, _)));
    if w.unit == Unit::Watchdog && checked && !r.restart_ok {
        return Err("a boundary is near (restart_ok 0)");
    }
    Ok(())
}

/// The version cannot run at all: an update whose link never moved goes back to `from`; anything
/// else is judged failed.
fn switch_failed_hard(cx: &mut Cx<'_>, w: Switch, why: &'static str) -> Effect {
    if untouched(cx, w) {
        cx.s.add_failed(w.to);
        cx.note(Note::Refused { version: w.to, why });
        cx.s.phase = Phase::Steady { current: w.from };
        return Effect::Done;
    }
    roll_back_now(cx, w.to, fallback(w.kind, w.from, cx.s.previous), why)
}

fn attempt_failed(cx: &mut Cx<'_>, w: Switch) -> Effect {
    let attempts = w.attempts.saturating_add(1);
    if attempts >= SWITCH_ATTEMPTS_MAX {
        let back = fallback(w.kind, w.from, cx.s.previous);
        return roll_back_now(cx, w.to, back, "switch failed");
    }
    cx.s.phase = Phase::Switching(Switch { attempts, ..w });
    Effect::Done
}

/// `to` runs on the unit: the floor is its generation at least (it rose when the link moved).
fn enter_judging(cx: &mut Cx<'_>, w: Switch, formats: u32) -> Effect {
    let rev_to = cx.local.rev_of(w.to);
    let report = cx.local.report(w.unit).filter(|r| Some(r.rev) != rev_to);
    cx.s.formats = cx.s.formats.max(formats);
    cx.s.phase = Phase::Judging(Judging {
        from: w.from,
        to: w.to,
        kind: w.kind,
        unit: w.unit,
        stage: Stage::Start,
        since_ms: cx.local.now_ms,
        since_epoch: report.and_then(|r| r.boundary.map(|b| b.epoch)),
        last_end_ms: 0,
        overruns: 0,
        near_ms: None,
        passed: w.passed,
    });
    Effect::Done
}

/// Health: the start check, then probation until a boundary of the judged revision ends ok.
fn judging(cx: &mut Cx<'_>, mut j: Judging) -> Effect {
    debug_assert!(j.to != 0 && j.to != j.from);
    // A unit the operator disabled since says nothing more: its silence judges nothing, and it
    // did not pass. As for a switch, the next managed unit takes its place, or every managed
    // unit passed on `to`.
    if !cx.local.units.contains(&j.unit) {
        if cx.local.units.is_empty() {
            cx.note(Note::Deferred { to: j.to, why: "its unit is no longer managed" });
            return Effect::Done;
        }
        return next_or_settled(cx, &j, j.passed);
    }
    let rev_to = cx.local.rev_of(j.to);
    let report = cx.local.report(j.unit).filter(|r| Some(r.rev) == rev_to).copied();
    observe(cx, &mut j, report);
    let back = fallback(j.kind, j.from, cx.s.previous);
    // The judged revision says itself since when its rounds fail: a blip or a reconnect is
    // over long before the bound, whenever this round happens to look.
    if report.is_some_and(|r| r.failing_ms() > FAILING_MAX_MS) {
        return roll_back_now(cx, j.to, back, "its ticks keep failing");
    }
    if j.overruns >= STRIKES_MAX {
        return roll_back_now(cx, j.to, back, "two tick overruns");
    }
    let now = cx.local.now_ms;
    // The probation's end is absolute, from the restart: a shorter one configured (a chain
    // with short epochs) ends the start check too, which is part of it.
    let start_ms = START_DEADLINE_MS.min(cx.local.probation_max_ms);
    let verdict = match j.stage {
        Stage::Start if now > j.since_ms.saturating_add(start_ms) => {
            Some(Err("no ok tick after the start"))
        }
        Stage::Start => None,
        Stage::Probation => probation(&j, report, now, cx.local.probation_max_ms),
    };
    match verdict {
        None => {
            cx.s.phase = Phase::Judging(j);
            Effect::Done
        }
        Some(Err(why)) => roll_back_now(cx, j.to, back, why),
        Some(Ok(())) => passed(cx, &j),
    }
}

/// Counts tick ends, overruns and the first sign of a near boundary.
fn observe(cx: &Cx<'_>, j: &mut Judging, report: Option<Report>) {
    let Some(r) = report else { return };
    // The judged revision counts its own overruns across the restarts systemd makes of it (a
    // new process takes the count from the report its predecessor left): systemd's own status
    // of the exit is gone five seconds later, when the next process starts.
    j.overruns = j.overruns.max(r.overruns);
    if let Some((outcome, end)) = r.last
        && end > j.since_ms
        && end > j.last_end_ms
    {
        j.last_end_ms = end;
        if outcome == Outcome::Ok {
            j.stage = Stage::Probation;
        }
    }
    // The deadline runs from when the unit last said a boundary is near. A `restart_ok 0` that
    // was not one (a failed tip read early in the epoch) is cancelled by the next `1`: neither
    // unit says `1` past a boundary before reporting its result (the primary holds `0` while a
    // close is pending; the watchdog decides the boundary on its first look past it).
    if j.stage == Stage::Probation {
        j.near_ms = if r.restart_ok { None } else { j.near_ms.or(Some(cx.local.now_ms)) };
    }
}

/// Which part of a boundary failed, for the log.
const fn failed_part(boundary: &Boundary) -> &'static str {
    match boundary.decided {
        Decided::Signer { close: Some(Outcome::Err), .. } => "the boundary's close failed",
        Decided::Signer { audit: Some(Outcome::Err), .. } => "the boundary's audit failed",
        Decided::Signer { .. } => "the boundary's send failed",
        Decided::Watchdog(_) => "the watchdog's boundary failed",
    }
}

/// Probation: over once the judged revision decided a boundary after the restart, well only when
/// all of it is `ok`. Until then the version is on the clock twice: from when it said a boundary
/// is near, and from the restart whatever it says.
fn probation(
    j: &Judging,
    report: Option<Report>,
    now: u64,
    probation_max_ms: u64,
) -> Option<Result<(), &'static str>> {
    // Silent: nothing from the judged revision since its last counted tick (or the restart) for
    // a whole tick's bound. A report that is only missing (the unit's runtime directory is emptied
    // at every stop and every boot) is waited for that long, not failed at once.
    let counted_ms = j.last_end_ms.max(j.since_ms);
    let heard_ms = report.map_or(counted_ms, |r| r.latest_ms().max(counted_ms));
    if now.saturating_sub(heard_ms) > SILENT_MS {
        return Some(Err("silent in probation"));
    }
    let named = report.and_then(|r| r.boundary);
    let decided = named.filter(|b| j.since_epoch.is_none_or(|e| b.epoch > e));
    match decided.and_then(|b| b.verdict().map(|v| (b, v))) {
        Some((_, Outcome::Ok)) => return Some(Ok(())),
        Some((b, Outcome::Err)) => return Some(Err(failed_part(&b))),
        // Nothing decided, or not all of it yet: a wait is not a decision.
        None => {}
    }
    if j.near_ms.is_some_and(|n| now > n.saturating_add(BOUNDARY_DEADLINE_MS)) {
        return Some(Err("no boundary result"));
    }
    if now > j.since_ms.saturating_add(probation_max_ms) {
        return Some(Err("no boundary decided by the probation deadline"));
    }
    None
}

/// Healthy on this unit: the next managed unit switches, or the version is steady.
fn passed(cx: &mut Cx<'_>, j: &Judging) -> Effect {
    next_or_settled(cx, j, j.passed.with(j.unit))
}

/// The first managed unit, in the restart order, that `to` has not passed on.
fn next_unit(cx: &Cx<'_>, passed: Passed) -> Option<Unit> {
    cx.local.units.iter().copied().find(|u| !passed.has(*u))
}

/// The next managed unit `to` has not passed on switches; with none, the version is steady.
fn next_or_settled(cx: &mut Cx<'_>, j: &Judging, passed: Passed) -> Effect {
    if let Some(unit) = next_unit(cx, passed) {
        cx.s.phase = Phase::Switching(Switch {
            from: j.from,
            to: j.to,
            kind: j.kind,
            attempts: 0,
            started_ms: cx.local.now_ms,
            asked_ms: 0,
            formats: cx.s.formats,
            unit,
            passed,
        });
        return Effect::Done;
    }
    settled(cx, j.from, j.to, j.kind);
    Effect::Done
}

/// Every managed unit passed on `to`: it is the version this host runs.
fn settled(cx: &mut Cx<'_>, from: u32, to: u32, kind: Kind) {
    let keep = |v: u32| v != to && cx.eligible(v) && cx.local.is_installed(v);
    cx.s.previous = match kind {
        Kind::Update if keep(from) => from,
        _ if keep(cx.s.previous) => cx.s.previous,
        _ => 0,
    };
    cx.s.add_seen(to);
    cx.s.phase = Phase::Steady { current: to };
    debug_assert!(cx.s.previous != to);
    cx.note(match kind {
        Kind::Update => Note::Installed { from, to },
        Kind::Rollback => Note::RolledBack { from, to },
    });
}

fn rolling_back(cx: &mut Cx<'_>, bad: u32, mut targets: Vec<u32>) -> Effect {
    debug_assert!(targets.len() <= crate::state::TARGETS_MAX);
    for _ in 0..=crate::state::TARGETS_MAX {
        let Some(&t) = targets.first() else { break };
        let prep =
            if t != bad && cx.eligible(t) { prepare(cx, t) } else { Prep::Drop("ineligible") };
        match prep {
            Prep::Need(e) => {
                cx.s.phase = Phase::RollingBack { bad, targets };
                return e;
            }
            Prep::Drop(why) => {
                cx.note(Note::Refused { version: t, why });
                targets.remove(0);
            }
            Prep::Ready => return start_rollback(cx, bad, t),
        }
    }
    debug_assert!(targets.is_empty());
    cx.note(Note::Stuck { version: bad });
    cx.s.phase = Phase::Stuck { current: bad, why: StuckWhy::NoTarget, since_ms: cx.local.now_ms };
    Effect::Done
}

fn start_rollback(cx: &mut Cx<'_>, bad: u32, to: u32) -> Effect {
    let Some(unit) = cx.first_unit() else {
        cx.s.phase = Phase::RollingBack { bad, targets: vec![to] };
        return Effect::Done;
    };
    let (started_ms, formats) = (cx.local.now_ms, formats_of(cx, to));
    let w = Switch {
        from: bad,
        to,
        kind: Kind::Rollback,
        attempts: 0,
        started_ms,
        asked_ms: 0,
        formats,
        unit,
        passed: Passed::NONE,
    };
    cx.s.phase = Phase::Switching(w);
    switching(cx, w)
}

fn stuck(cx: &mut Cx<'_>, current: u32, since_ms: u64) -> Effect {
    cx.note(Note::Stuck { version: current });
    if cx.local.now_ms < since_ms.saturating_add(STUCK_RETRY_MS) {
        return Effect::Done;
    }
    let targets = targets(cx, current, cx.s.previous);
    if targets.is_empty() {
        cx.s.phase = Phase::Stuck { current, why: StuckWhy::NoTarget, since_ms: cx.local.now_ms };
        return Effect::Done;
    }
    cx.s.phase = Phase::RollingBack { bad: current, targets: targets.clone() };
    rolling_back(cx, current, targets)
}

/// Steady: the updater binary of `current` is switched to after its self-test, then versions
/// nothing points at are pruned.
fn self_update(cx: &mut Cx<'_>, current: u32, candidate: Option<u32>) -> Effect {
    let l = cx.local;
    let wanted = current != 0
        && l.updater_link != Some(current)
        && l.updater_restored != Some(current)
        && l.is_installed(current)
        && cx.probes.updater_linked.is_none();
    if wanted {
        match cx.probes.verified.get(&current) {
            None => return Effect::Verify(current),
            Some(false) => cx.note(Note::Refused { version: current, why: "digest (updater)" }),
            Some(true) => match cx.probes.self_test.get(&current) {
                None => return Effect::SelfTest(current),
                Some(false) => cx.note(Note::Refused { version: current, why: "self-test" }),
                Some(true) => match switch_updater(cx, current) {
                    Some(effect) => return effect,
                    None => {
                        let why = "the updater it replaces could not be made the fallback";
                        cx.note(Note::Refused { version: current, why });
                    }
                },
            },
        }
    }
    prune(cx, current, candidate)
}

/// The updater of `current` takes over, once the one it replaces is the fallback: the link is
/// read back, so a removal of a revoked fallback earlier in the round, or a link that could not
/// be set, never passes for it (`None`: not this round). An outgoing updater that was revoked
/// is no fallback: the fallback stays what it was (and is removed if revoked itself).
fn switch_updater(cx: &Cx<'_>, current: u32) -> Option<Effect> {
    let outgoing = cx.local.updater_link.filter(|v| !cx.s.is_revoked(*v));
    match outgoing {
        Some(v) if cx.local.updater_previous_link != Some(v) => {
            let tried = cx.probes.fallback.contains(&Some(v));
            (!tried).then_some(Effect::UpdaterFallback(Some(v)))
        }
        _ => Some(Effect::LinkUpdater(current)),
    }
}

/// Keeps current, previous, what the links name and the pending update; at most these.
fn prune(cx: &Cx<'_>, current: u32, candidate: Option<u32>) -> Effect {
    if cx.probes.pruned {
        return Effect::Done;
    }
    let l = cx.local;
    let keep = [Some(current), Some(cx.s.previous), l.current_link, l.updater_link];
    let keep = [keep.as_slice(), &[l.updater_previous_link, candidate]].concat();
    let gone: Vec<u32> =
        l.installed.iter().map(|i| i.version).filter(|v| !keep.contains(&Some(*v))).collect();
    debug_assert!(!gone.contains(&current));
    if gone.is_empty() { Effect::Done } else { Effect::Prune(gone) }
}
