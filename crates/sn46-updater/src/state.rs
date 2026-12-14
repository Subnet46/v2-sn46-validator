//! What the updater keeps between rounds: one [`Phase`] and the sticky sets, as versioned text.
//!
//! The file starts `sn46-updater-state <format>`. A newer updater reads every older format (the
//! `--self-test` of a new updater parses the state the old one wrote before it is switched to);
//! [`State::parse`] dispatches on the format and every field is checked.

use std::fmt::Write as _;

/// The format this build writes. Every format up to it is read.
pub const STATE_FORMAT: u32 = 1;
/// The largest state file read.
pub const STATE_BYTES_MAX: u64 = 64 * 1024;
/// Versions remembered as failed here; the lowest is forgotten past this.
pub const FAILED_MAX: usize = 32;
/// Versions remembered as revoked; the lowest is forgotten past this.
pub const REVOKED_MAX: usize = 64;
/// Versions remembered as `blocked-config`; the lowest is forgotten past this.
pub const BLOCKED_MAX: usize = 8;
/// Release versions remembered as seen eligible; the lowest is forgotten past this.
pub const SEEN_MAX: usize = 8;
/// Rollback targets: previous, newest installed, newest from the snapshot.
pub const TARGETS_MAX: usize = 3;
const HEADER: &str = "sn46-updater-state";

/// A unit the updater manages. Restarted one at a time, in this order: the signer first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Unit {
    Signer,
    Watchdog,
}

impl Unit {
    pub const ALL: [Self; 2] = [Self::Signer, Self::Watchdog];
    pub const fn name(self) -> &'static str {
        match self {
            Self::Signer => "sn46-signer",
            Self::Watchdog => "sn46-watchdog",
        }
    }
    /// The `--role` the unit runs, as its report spells it.
    pub const fn role(self) -> &'static str {
        match self {
            Self::Signer => "primary",
            Self::Watchdog => "watchdog",
        }
    }
    pub const fn index(self) -> usize {
        match self {
            Self::Signer => 0,
            Self::Watchdog => 1,
        }
    }
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|u| u.name() == name)
    }
}

/// The units a switch's version passed on so far. A unit the operator added to the managed set
/// during the switch has not, whatever its place in the order (Codex pass 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Passed {
    signer: bool,
    watchdog: bool,
}

impl Passed {
    pub const NONE: Self = Self { signer: false, watchdog: false };
    pub const fn has(self, unit: Unit) -> bool {
        match unit {
            Unit::Signer => self.signer,
            Unit::Watchdog => self.watchdog,
        }
    }
    #[must_use]
    pub const fn with(self, unit: Unit) -> Self {
        match unit {
            Unit::Signer => Self { signer: true, ..self },
            Unit::Watchdog => Self { watchdog: true, ..self },
        }
    }
    /// The units before `unit` in the restart order: what a switch on `unit` had passed when
    /// every unit stayed managed, and what a state line without the field means.
    pub fn before(unit: Unit) -> Self {
        Unit::ALL.into_iter().filter(|u| *u < unit).fold(Self::NONE, Self::with)
    }
    /// The field of a state line: nothing when it is [`Passed::before`] the unit (so a line of
    /// the format's first build reads and writes back as it was).
    fn text(self, unit: Unit) -> String {
        if self == Self::before(unit) {
            return String::new();
        }
        let names: Vec<&str> =
            Unit::ALL.into_iter().filter(|u| self.has(*u)).map(Unit::name).collect();
        if names.is_empty() { " -".to_owned() } else { format!(" {}", names.join(",")) }
    }
    fn parse(s: Option<&&str>, unit: Unit) -> Option<Self> {
        let Some(s) = s else { return Some(Self::before(unit)) };
        if *s == "-" {
            return Some(Self::NONE);
        }
        let mut passed = Self::NONE;
        for name in s.split(',') {
            let unit = Unit::from_name(name)?;
            (!passed.has(unit)).then_some(())?;
            passed = passed.with(unit);
        }
        Some(passed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// To a newer release.
    Update,
    /// Away from a failed or revoked version.
    Rollback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// Until the first `ok` tick end of the judged revision.
    Start,
    /// Until a boundary of the judged revision ends `ok`.
    Probation,
}

/// Why the updater is stuck. A closed set: nothing steers on free text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StuckWhy {
    /// The running version is failed or revoked and no eligible target exists.
    NoTarget,
}

/// `current` is being pointed at `to` and `unit` restarted onto it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Switch {
    pub from: u32,
    pub to: u32,
    pub kind: Kind,
    /// Failed link-and-restart attempts so far.
    pub attempts: u32,
    pub started_ms: u64,
    /// When the unit's restart onto `to` was last asked for, unix ms; 0 before the first. It
    /// is written before the restart is made: a round that died after it left no result, and
    /// the start deadline of a unit that then says nothing runs from here.
    pub asked_ms: u64,
    /// The stored-data format generation `to` writes (its `--formats`), read before the
    /// switch began: once `current` names `to` it may run, and the floor is this at least.
    pub formats: u32,
    pub unit: Unit,
    /// The units `to` passed on before this one.
    pub passed: Passed,
}

/// A version being judged on one unit (issue 13: health).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judging {
    pub from: u32,
    pub to: u32,
    pub kind: Kind,
    pub unit: Unit,
    pub stage: Stage,
    /// When the unit was restarted onto `to`, unix ms.
    pub since_ms: u64,
    /// The boundary epoch the unit's report named before the restart; a probation boundary must
    /// be newer.
    pub since_epoch: Option<u64>,
    /// The newest tick end of `to` counted, unix ms.
    pub last_end_ms: u64,
    /// Exit-75 tick overruns `to` has reported.
    pub overruns: u32,
    /// When `to` first said a boundary is near (`restart_ok 0`), unix ms.
    pub near_ms: Option<u64>,
    /// The units `to` passed on before this one.
    pub passed: Passed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Phase {
    /// `current` is judged healthy on every managed unit (0 before the first install).
    Steady {
        current: u32,
    },
    Switching(Switch),
    Judging(Judging),
    /// `bad` is left for the first of `targets` that verifies, passes preflight and starts.
    RollingBack {
        bad: u32,
        targets: Vec<u32>,
    },
    /// `current` is failed or revoked and nothing eligible exists: an alarm every round, a new
    /// look for targets every [`crate::STUCK_RETRY_MS`].
    Stuck {
        current: u32,
        why: StuckWhy,
        since_ms: u64,
    },
}

/// A version whose preflight exited 78 on this host, and the config mtime it was tried at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Blocked {
    pub version: u32,
    pub config_mtime: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    pub phase: Phase,
    /// The last version judged healthy before `current`: the first rollback target. 0 for none.
    pub previous: u32,
    /// Versions that failed here, ascending. Never a target again.
    pub failed: Vec<u32>,
    /// Versions a root-signed revocation named, ascending. Sticky: an older snapshot without the
    /// revocation does not bring one back.
    pub revoked: Vec<u32>,
    /// Release versions seen eligible, ascending: nothing below the highest of them that still
    /// is eligible is installed as an update. More than the one highest: when that one is
    /// revoked, the next still holds against a replayed older snapshot.
    pub seen: Vec<u32>,
    pub blocked: Vec<Blocked>,
    /// The stored-data format generation (`--formats`) of the newest version started here. An
    /// older binary reading less is never a rollback target.
    pub formats: u32,
}

impl Default for State {
    fn default() -> Self {
        Self::first(0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StateError {
    #[error("the state file does not start with a known format line")]
    Header,
    #[error("the state file's format {0} is newer than this updater")]
    Newer(u32),
    #[error("the state file's line {0} does not parse")]
    Line(usize),
    #[error("the state file breaks a limit or an ordering rule")]
    Rule,
}

impl State {
    /// A first install, or an install found by its `current` link.
    pub fn first(current: u32) -> Self {
        Self {
            phase: Phase::Steady { current },
            previous: 0,
            failed: Vec::new(),
            revoked: Vec::new(),
            seen: if current == 0 { Vec::new() } else { vec![current] },
            blocked: Vec::new(),
            formats: 0,
        }
    }

    /// The version `current` runs or is being switched to: the one whose health matters.
    pub const fn running(&self) -> u32 {
        match &self.phase {
            Phase::Steady { current } | Phase::Stuck { current, .. } => *current,
            Phase::Switching(w) => w.to,
            Phase::Judging(j) => j.to,
            Phase::RollingBack { bad, .. } => *bad,
        }
    }

    pub fn is_failed(&self, v: u32) -> bool {
        self.failed.binary_search(&v).is_ok()
    }
    pub fn is_revoked(&self, v: u32) -> bool {
        self.revoked.binary_search(&v).is_ok()
    }
    pub fn is_blocked(&self, v: u32, config_mtime: u64) -> bool {
        self.blocked.iter().any(|b| b.version == v && b.config_mtime == config_mtime)
    }

    /// Adds to a sorted, bounded set; past `max` the lowest goes (the oldest version matters
    /// least: it is below everything newer anyway).
    pub fn add_sorted(set: &mut Vec<u32>, v: u32, max: usize) {
        if let Err(at) = set.binary_search(&v) {
            set.insert(at, v);
        }
        if set.len() > max {
            set.remove(0);
        }
        debug_assert!(set.len() <= max);
        debug_assert!(set.is_sorted());
    }
    pub fn add_failed(&mut self, v: u32) {
        Self::add_sorted(&mut self.failed, v, FAILED_MAX);
    }
    pub fn add_revoked(&mut self, v: u32) {
        Self::add_sorted(&mut self.revoked, v, REVOKED_MAX);
    }
    pub fn add_seen(&mut self, v: u32) {
        Self::add_sorted(&mut self.seen, v, SEEN_MAX);
    }
    pub fn add_blocked(&mut self, b: Blocked) {
        self.blocked.retain(|x| x.version != b.version);
        self.blocked.push(b);
        self.blocked.sort_by_key(|x| x.version);
        if self.blocked.len() > BLOCKED_MAX {
            self.blocked.remove(0);
        }
        debug_assert!(self.blocked.len() <= BLOCKED_MAX);
    }

    pub fn to_text(&self) -> String {
        let mut out = format!("{HEADER} {STATE_FORMAT}\n");
        let _ = writeln!(out, "phase {}", phase_text(&self.phase));
        let _ = writeln!(out, "previous {}", self.previous);
        let _ = writeln!(out, "failed {}", list(&self.failed));
        let _ = writeln!(out, "revoked {}", list(&self.revoked));
        let _ = writeln!(out, "seen {}", list(&self.seen));
        let blocked: Vec<String> =
            self.blocked.iter().map(|b| format!("{}@{}", b.version, b.config_mtime)).collect();
        let blocked = if blocked.is_empty() { "-".to_owned() } else { blocked.join(",") };
        let _ = writeln!(out, "blocked {blocked}");
        let _ = writeln!(out, "formats {}", self.formats);
        debug_assert!(Self::parse(&out).as_ref() == Ok(self), "the text reads back");
        out
    }

    /// Any format up to [`STATE_FORMAT`].
    pub fn parse(text: &str) -> Result<Self, StateError> {
        let mut lines = text.lines();
        let header = lines.next().ok_or(StateError::Header)?;
        let format = match header.split(' ').collect::<Vec<_>>().as_slice() {
            [HEADER, f] => f.parse::<u32>().map_err(|_| StateError::Header)?,
            _ => return Err(StateError::Header),
        };
        let state = match format {
            1 => parse_v1(lines)?,
            f if f > STATE_FORMAT => return Err(StateError::Newer(f)),
            _ => return Err(StateError::Header),
        };
        state.check()?;
        Ok(state)
    }

    fn check(&self) -> Result<(), StateError> {
        let sorted = |s: &[u32]| s.windows(2).all(|w| w.first() < w.get(1));
        let ok = self.failed.len() <= FAILED_MAX
            && self.revoked.len() <= REVOKED_MAX
            && self.blocked.len() <= BLOCKED_MAX
            && self.seen.len() <= SEEN_MAX
            && sorted(&self.seen)
            && sorted(&self.failed)
            && sorted(&self.revoked)
            && match &self.phase {
                Phase::RollingBack { targets, .. } => targets.len() <= TARGETS_MAX,
                Phase::Switching(w) => w.attempts < crate::SWITCH_ATTEMPTS_MAX && w.to != 0,
                _ => true,
            };
        if ok { Ok(()) } else { Err(StateError::Rule) }
    }
}

fn list(v: &[u32]) -> String {
    if v.is_empty() {
        "-".to_owned()
    } else {
        v.iter().map(u32::to_string).collect::<Vec<_>>().join(",")
    }
}

const fn kind_text(k: Kind) -> &'static str {
    match k {
        Kind::Update => "update",
        Kind::Rollback => "rollback",
    }
}

fn opt(v: Option<u64>) -> String {
    v.map_or_else(|| "-".to_owned(), |v| v.to_string())
}

fn phase_text(p: &Phase) -> String {
    match p {
        Phase::Steady { current } => format!("steady {current}"),
        Phase::Switching(w) => format!(
            "switching {} {} {} {} {} {} {} {}{}",
            w.from,
            w.to,
            kind_text(w.kind),
            w.attempts,
            w.started_ms,
            w.asked_ms,
            w.formats,
            w.unit.name(),
            w.passed.text(w.unit),
        ),
        Phase::Judging(j) => format!(
            "judging {} {} {} {} {} {} {} {} {} {}{}",
            j.from,
            j.to,
            kind_text(j.kind),
            j.unit.name(),
            match j.stage {
                Stage::Start => "start",
                Stage::Probation => "probation",
            },
            j.since_ms,
            opt(j.since_epoch),
            j.last_end_ms,
            j.overruns,
            opt(j.near_ms),
            j.passed.text(j.unit),
        ),
        Phase::RollingBack { bad, targets } => format!("rolling-back {bad} {}", list(targets)),
        Phase::Stuck { current, why, since_ms } => {
            let why = match why {
                StuckWhy::NoTarget => "no-target",
            };
            format!("stuck {current} {why} {since_ms}")
        }
    }
}

/// Format 1: seven `key value` lines in a fixed order after the header.
fn parse_v1<'a>(mut lines: impl Iterator<Item = &'a str>) -> Result<State, StateError> {
    let mut field = |n: usize, key: &str| -> Result<&'a str, StateError> {
        let line = lines.next().ok_or(StateError::Line(n))?;
        let (k, v) = line.split_once(' ').ok_or(StateError::Line(n))?;
        if k == key { Ok(v) } else { Err(StateError::Line(n)) }
    };
    let phase = parse_phase(field(2, "phase")?).ok_or(StateError::Line(2))?;
    let previous = num(field(3, "previous")?).ok_or(StateError::Line(3))?;
    let failed = parse_list(field(4, "failed")?).ok_or(StateError::Line(4))?;
    let revoked = parse_list(field(5, "revoked")?).ok_or(StateError::Line(5))?;
    let seen = parse_list(field(6, "seen")?).ok_or(StateError::Line(6))?;
    let blocked = parse_blocked(field(7, "blocked")?).ok_or(StateError::Line(7))?;
    let formats = num(field(8, "formats")?).ok_or(StateError::Line(8))?;
    if lines.next().is_some() {
        return Err(StateError::Line(9));
    }
    Ok(State { phase, previous, failed, revoked, seen, blocked, formats })
}

/// Digits only: no sign, no spaces, no empty string.
fn num<T: std::str::FromStr>(s: &str) -> Option<T> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn opt_num(s: &str) -> Option<Option<u64>> {
    if s == "-" { Some(None) } else { num(s).map(Some) }
}

fn parse_list(s: &str) -> Option<Vec<u32>> {
    if s == "-" {
        return Some(Vec::new());
    }
    let v: Vec<u32> = s.split(',').map(num).collect::<Option<_>>()?;
    (v.len() <= REVOKED_MAX).then_some(v)
}

fn parse_blocked(s: &str) -> Option<Vec<Blocked>> {
    if s == "-" {
        return Some(Vec::new());
    }
    let out: Vec<Blocked> = s
        .split(',')
        .map(|b| {
            let (v, m) = b.split_once('@')?;
            Some(Blocked { version: num(v)?, config_mtime: num(m)? })
        })
        .collect::<Option<_>>()?;
    (out.len() <= BLOCKED_MAX).then_some(out)
}

fn parse_kind(s: &str) -> Option<Kind> {
    match s {
        "update" => Some(Kind::Update),
        "rollback" => Some(Kind::Rollback),
        _ => None,
    }
}

fn parse_phase(s: &str) -> Option<Phase> {
    let w: Vec<&str> = s.split(' ').collect();
    match w.as_slice() {
        ["steady", c] => Some(Phase::Steady { current: num(c)? }),
        ["switching", from, to, kind, attempts, started, asked, formats, unit, passed @ ..]
            if passed.len() <= 1 =>
        {
            let unit = Unit::from_name(unit)?;
            Some(Phase::Switching(Switch {
                from: num(from)?,
                to: num(to)?,
                kind: parse_kind(kind)?,
                attempts: num(attempts)?,
                started_ms: num(started)?,
                asked_ms: num(asked)?,
                formats: num(formats)?,
                unit,
                passed: Passed::parse(passed.first(), unit)?,
            }))
        }
        ["judging", rest @ ..] => parse_judging(rest).map(Phase::Judging),
        ["rolling-back", bad, targets] => {
            let targets = parse_list(targets)?;
            (targets.len() <= TARGETS_MAX).then_some(())?;
            Some(Phase::RollingBack { bad: num(bad)?, targets })
        }
        ["stuck", c, "no-target", since] => {
            Some(Phase::Stuck { current: num(c)?, why: StuckWhy::NoTarget, since_ms: num(since)? })
        }
        _ => None,
    }
}

fn parse_judging(w: &[&str]) -> Option<Judging> {
    let [from, to, kind, unit, stage, since, epoch, last_end, overruns, near, passed @ ..] = w
    else {
        return None;
    };
    (passed.len() <= 1).then_some(())?;
    let unit = Unit::from_name(unit)?;
    Some(Judging {
        from: num(from)?,
        to: num(to)?,
        kind: parse_kind(kind)?,
        unit,
        stage: match *stage {
            "start" => Stage::Start,
            "probation" => Stage::Probation,
            _ => return None,
        },
        since_ms: num(since)?,
        since_epoch: opt_num(epoch)?,
        last_end_ms: num(last_end)?,
        overruns: num(overruns)?,
        near_ms: opt_num(near)?,
        passed: Passed::parse(passed.first(), unit)?,
    })
}
