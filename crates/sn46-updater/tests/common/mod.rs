//! The in-memory host: files, links, a fake download server and tarballs, and a simulated
//! signer and watchdog that write reports, hold their lock, and get restarted. It checks the
//! updater's invariants at the moment of each effect and records every violation.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::missing_panics_doc
)]

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use sn46_hop::kit::{House, Kit, Seeds, sample_os};
use sn46_hop::signed::SignedSnapshot;
use sn46_types::ids::UnixSecs;
use sn46_types::release::{
    Component, ReleaseKind, ReleaseParts, ReleaseRecord, SignedRelease, Verified, Want,
};
use sn46_types::snapshot::Snapshot;
use sn46_updater::config::Config;
use sn46_updater::host::{Host, HostError, Lock};
use sn46_updater::release::{META_FILE, Meta, bundle_name};
use sn46_updater::report::{Activity, Boundary, Decided, Outcome, Report, Sent};
use sn46_updater::round::{RoundInput, Summary, lock_path, report_path, run_round};
use sn46_updater::state::{Kind, Phase, State, Unit};

pub const INSTALL: &str = "/opt/v";
pub const STATE: &str = "/var/u/state";
pub const CONTROL: &str = "https://control.example/v1/snapshot";
pub const T0: u64 = 1_800_000_000_000;
/// The simulated epoch: 72 minutes.
pub const EPOCH_MS: u64 = 4_320_000;

pub fn kit() -> Kit {
    Kit::new(
        &Seeds { root: [1; 32], issuer: [2; 32], router: [3; 32], control: [4; 32] },
        UnixSecs::new(1_700_000_000),
    )
    .unwrap()
}

pub fn config(units: &[&str]) -> Config {
    Config {
        install_dir: INSTALL.into(),
        state_file: STATE.into(),
        units: Some(units.iter().map(|u| (*u).to_owned()).collect()),
        spread_secs: 0,
        fetch_cmd: ["fetch", "{url}", "{out}"].map(str::to_owned).to_vec(),
        validator_hotkey_file: "/etc/sn46/signer.toml".into(),
        // The built-in rule at the simulated epoch: one epoch and a boundary's deadline.
        probation_max_secs: (EPOCH_MS + sn46_updater::BOUNDARY_DEADLINE_MS) / 1_000,
    }
}

pub fn rev(v: u32) -> [u8; 20] {
    [u8::try_from(v).unwrap(); 20]
}

/// A genuine binary of version `v`.
pub fn binary(name: &str, v: u32) -> Vec<u8> {
    format!("{name} build {v}").into_bytes()
}

pub fn base_url(v: u32) -> String {
    format!("https://r.example/v{v}/")
}

pub fn tarball(v: u32) -> Vec<u8> {
    format!("tarball of {v}").into_bytes()
}

pub fn sums(v: u32) -> Vec<u8> {
    let d = sn46_hop::http::hex(&sn46_hop::crypto::sha256(&tarball(v)));
    format!("{d}  {}.tar.gz\n", bundle_name()).into_bytes()
}

pub fn record(v: u32, kind: ReleaseKind, dev: bool) -> ReleaseRecord {
    let release = kind == ReleaseKind::Release;
    ReleaseRecord::new(ReleaseParts {
        kind,
        component: Component::Validator,
        dev,
        version: v,
        git_rev: if release { rev(v) } else { [0; 20] },
        not_before: UnixSecs::new(0),
        artifact: if release { sn46_hop::crypto::sha256(&sums(v)) } else { [0; 32] },
        compose: [0; 32],
        url: if release { base_url(v) } else { String::new() },
    })
    .unwrap()
}

pub fn signed(k: &Kit, r: ReleaseRecord) -> SignedRelease {
    let signature = k.root.sign(&r.to_bytes());
    SignedRelease { record: r, signature }
}

/// `records` as the updater holds them once the root's signature on each was checked.
pub fn verified(records: Vec<ReleaseRecord>) -> Verified {
    let k = kit();
    let root = k.root_public();
    let signed: Vec<SignedRelease> = records.into_iter().map(|r| signed(&k, r)).collect();
    let want = Want { component: Component::Validator, dev: false, root: &root };
    want.verified(&signed, sn46_hop::crypto::ed25519_valid)
}

/// The line a unit writes for `r` (`sn46_signer::health::Report::text`; the signer's own tests
/// hold the two together).
pub fn report_text(r: &Report) -> String {
    let word = |o: Option<Outcome>| match o {
        Some(Outcome::Ok) => "ok",
        Some(Outcome::Err) => "err",
        None => "-",
    };
    let phase = match (r.activity, r.unit) {
        (Activity::Wait, _) => "wait",
        (Activity::Busy, Unit::Signer) => "tick",
        (Activity::Busy, Unit::Watchdog) => "check",
    };
    let (last, end) = r.last.map_or(("none", 0), |(o, at)| (word(Some(o)), at));
    let epoch = r.boundary.map_or_else(|| "-".to_owned(), |b| b.epoch.to_string());
    let decided = match (r.unit, r.boundary.map(|b| b.decided)) {
        (_, Some(Decided::Signer { close, audit, send })) => {
            let send = match send {
                Some(Sent::Ok) => "ok",
                Some(Sent::Err) => "err",
                Some(Sent::Unsent) => "unsent",
                None => "-",
            };
            format!("{} {} {send}", word(close), word(audit))
        }
        (_, Some(Decided::Watchdog(watch))) => word(Some(watch)).to_owned(),
        (Unit::Signer, None) => "- - -".to_owned(),
        (Unit::Watchdog, None) => "-".to_owned(),
    };
    format!(
        "v3 {} {} {phase} {} {last} {end} {} {} {} {epoch} {decided}\n",
        sn46_hop::http::hex(&r.rev),
        r.unit.role(),
        r.phase_since_ms,
        u8::from(r.restart_ok),
        r.overruns,
        r.failing_since_ms.map_or_else(|| "-".to_owned(), |at| at.to_string()),
    )
}

/// A boundary at `epoch` with everything the unit decides there decided `outcome`.
pub fn whole(unit: Unit, epoch: u64, outcome: Outcome) -> Boundary {
    let decided = match unit {
        Unit::Signer => {
            let all = Some(outcome);
            let send = Some(if outcome == Outcome::Ok { Sent::Ok } else { Sent::Err });
            Decided::Signer { close: all, audit: all, send }
        }
        Unit::Watchdog => Decided::Watchdog(outcome),
    };
    Boundary { epoch, decided }
}

/// Control's snapshot carrying `records`, as served.
pub fn snapshot_bytes(k: &Kit, records: Vec<SignedRelease>) -> Vec<u8> {
    carrier(k, 1, records, true)
}

/// A snapshot of `version` carrying `records`: signed by control, or (`genuine` false) with a
/// signature over it that does not open, as anyone on the path could make one.
pub fn carrier(k: &Kit, version: u64, records: Vec<SignedRelease>, genuine: bool) -> Vec<u8> {
    let house = House {
        version,
        now: UnixSecs::new(1_700_000_000),
        endpoint: "https://house.example:8443",
        providers: &[],
        os: sample_os(1),
        image: [5; 32],
    };
    let signed = k.house_snapshot(&house).unwrap();
    let snap = Snapshot::parse(&signed.bytes).unwrap().with_releases(records).unwrap();
    let bytes = snap.to_bytes();
    let signature = if genuine { k.control_key.sign(&bytes) } else { [0; 64] };
    SignedSnapshot { signature, bytes, ..signed }.to_bytes()
}

/// How a version behaves once running.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Behaviour {
    Good,
    /// Every tick ends `err`.
    ErrTicks,
    /// Writes nothing.
    Silent,
    /// Every tick overruns: exit 75, restarted by systemd.
    Overrun,
    /// Ticks fine, but at its boundary the audit refuses the close it stored (the burn row
    /// goes); the watchdog's boundary ends `err`.
    BoundaryErr,
    /// Ticks fine for ever and decides no boundary: its close only ever waits.
    NeverDecides,
    /// Exits 78 at every start, before any report (a runtime it was not made for).
    CannotStart,
}

#[derive(Debug, Clone, Default)]
pub struct UnitSim {
    pub running: Option<u32>,
    pub started_ms: u64,
    /// The unit's own tick holds its lock.
    pub busy: bool,
    /// Ticks of the running version past their bound since the unit was last stopped.
    pub overruns: u32,
    /// systemd holds the unit as failed: it exited at a start it could not make.
    pub failed: bool,
    pub restart_ok: bool,
    pub restarted_count: u32,
}

#[derive(Debug, Clone)]
pub struct World {
    pub now_ms: u64,
    pub files: BTreeMap<PathBuf, Vec<u8>>,
    pub mtimes: BTreeMap<PathBuf, u64>,
    pub links: BTreeMap<PathBuf, String>,
    pub served: BTreeMap<String, Vec<u8>>,
    pub fetch_fails: bool,
    pub enabled: [bool; 2],
    pub units: [UnitSim; 2],
    pub restart_fails: bool,
    /// `updater/previous` cannot be written.
    pub fallback_fails: bool,
    pub behaviour: BTreeMap<u32, Behaviour>,
    pub preflight: BTreeMap<u32, i32>,
    pub formats: BTreeMap<u32, u32>,
    pub self_test_ok: BTreeMap<u32, bool>,
    /// Files hashed this round and not written since.
    pub hashed: BTreeSet<PathBuf>,
    /// Self-tests that passed this round.
    pub self_tested: BTreeSet<u32>,
    pub violations: Vec<String>,
    /// Effects in order, for the tests to read.
    pub log: Vec<String>,
    /// Mutating calls left before the process "crashes" (a panic caught by the test).
    pub crash_in: Option<u32>,
    /// How long a fetch that gets nothing hangs before it gives up.
    pub fetch_hangs_ms: u64,
    /// The operator disables and stops this unit while the next fetch runs.
    pub disable_in_fetch: Option<Unit>,
}

/// The world, and whether the updater holds each unit's lock (outside the world: a guard
/// releases it when dropped).
#[derive(Debug)]
pub struct Mem(pub RefCell<World>, pub std::rc::Rc<[std::cell::Cell<bool>; 2]>);

/// The updater's hold on a unit's lock, released when dropped.
#[derive(Debug)]
pub struct Guard(std::rc::Rc<[std::cell::Cell<bool>; 2]>, usize);

impl Drop for Guard {
    fn drop(&mut self) {
        self.0[self.1].set(false);
    }
}

impl Mem {
    pub fn new() -> Self {
        let mut served = BTreeMap::new();
        for v in 1..=9 {
            served.insert(format!("{}SHA256SUMS", base_url(v)), sums(v));
            served.insert(format!("{}{}.tar.gz", base_url(v), bundle_name()), tarball(v));
        }
        // The signer's config names its auditor's file, as every working install's does.
        let signer_toml = b"audit_config = \"/etc/sn46/audit.toml\"\n".to_vec();
        let files = BTreeMap::from([(PathBuf::from("/etc/sn46/signer.toml"), signer_toml)]);
        Self(
            RefCell::new(World {
                now_ms: T0,
                files,
                mtimes: BTreeMap::new(),
                links: BTreeMap::new(),
                served,
                fetch_fails: false,
                enabled: [true, false],
                units: [UnitSim::default(), UnitSim::default()],
                restart_fails: false,
                fallback_fails: false,
                behaviour: BTreeMap::new(),
                preflight: BTreeMap::new(),
                formats: BTreeMap::new(),
                self_test_ok: BTreeMap::new(),
                hashed: BTreeSet::new(),
                self_tested: BTreeSet::new(),
                violations: Vec::new(),
                log: Vec::new(),
                crash_in: None,
                fetch_hangs_ms: 0,
                disable_in_fetch: None,
            }),
            std::rc::Rc::default(),
        )
    }

    pub fn w(&self) -> std::cell::RefMut<'_, World> {
        self.0.borrow_mut()
    }

    /// Version `v` installed as the updater would have left it.
    pub fn install(&self, v: u32) {
        let mut w = self.w();
        let dir = PathBuf::from(INSTALL).join(v.to_string());
        let mut digests = [[0u8; 32]; 3];
        for (slot, name) in digests.iter_mut().zip(sn46_updater::release::BINARIES) {
            w.files.insert(dir.join(name), binary(name, v));
            *slot = sn46_hop::crypto::sha256(&binary(name, v));
        }
        let meta = Meta { version: v, rev: rev(v), digests };
        w.files.insert(dir.join(META_FILE), meta.to_text().into_bytes());
    }

    /// `v` installed, current, running on the enabled units, state steady on it.
    pub fn running(&self, v: u32, previous: u32) {
        self.install(v);
        if previous > 0 {
            self.install(previous);
        }
        let mut w = self.w();
        w.links.insert(PathBuf::from(INSTALL).join("current"), v.to_string());
        w.links.insert(PathBuf::from(INSTALL).join("updater/current"), format!("../{v}"));
        let now = w.now_ms;
        for u in Unit::ALL {
            if w.enabled[u.index()] {
                w.units[u.index()].running = Some(v);
                w.units[u.index()].started_ms = now - 600_000;
                w.units[u.index()].restart_ok = true;
            }
        }
        let mut s = State::first(v);
        s.previous = previous;
        w.files.insert(PathBuf::from(STATE), s.to_text().into_bytes());
        drop(w);
        self.tick_units(Outcome::Ok);
    }

    /// The host goes down: `/run` is emptied (every report and round lock), no unit runs, and
    /// systemd's restart counts start over.
    pub fn reboot(&self) {
        let mut w = self.w();
        for u in Unit::ALL {
            w.files.remove(Path::new(report_path(u)));
            // The test's own count of the updater's restarts is kept.
            let restarted_count = w.units[u.index()].restarted_count;
            w.units[u.index()] = UnitSim { restarted_count, ..UnitSim::default() };
        }
    }

    /// systemd starts the enabled units from the `current` link; each writes its first report,
    /// with nothing done and nothing decided yet.
    pub fn boot(&self) {
        let mut w = self.w();
        let now = w.now_ms;
        let current = w.links.get(&PathBuf::from(INSTALL).join("current")).cloned();
        let Some(v) = current.and_then(|t| t.parse::<u32>().ok()) else { return };
        for u in Unit::ALL {
            if !w.enabled[u.index()] {
                continue;
            }
            let restarted_count = w.units[u.index()].restarted_count;
            w.units[u.index()] = UnitSim {
                running: Some(v),
                started_ms: now,
                restarted_count,
                ..UnitSim::default()
            };
            let r = Report {
                rev: rev(v),
                unit: u,
                activity: Activity::Wait,
                phase_since_ms: now,
                last: None,
                restart_ok: false,
                overruns: 0,
                failing_since_ms: None,
                boundary: None,
            };
            w.files.insert(PathBuf::from(report_path(u)), report_text(&r).into_bytes());
        }
    }

    pub fn state(&self) -> State {
        let w = self.0.borrow();
        State::parse(std::str::from_utf8(&w.files[Path::new(STATE)]).unwrap()).unwrap()
    }
    pub fn set_state(&self, s: &State) {
        self.w().files.insert(PathBuf::from(STATE), s.to_text().into_bytes());
    }

    pub fn serve_snapshot(&self, bytes: Vec<u8>) {
        self.w().served.insert(CONTROL.into(), bytes);
    }

    /// Every running unit writes a `wait` report after a tick ending `outcome`, now.
    pub fn tick_units(&self, outcome: Outcome) {
        let mut w = self.w();
        let now = w.now_ms;
        for u in Unit::ALL {
            let sim = w.units[u.index()].clone();
            let Some(v) = sim.running else { continue };
            let r = Report {
                rev: rev(v),
                unit: u,
                activity: Activity::Wait,
                phase_since_ms: now,
                last: Some((outcome, now)),
                restart_ok: sim.restart_ok,
                overruns: sim.overruns,
                failing_since_ms: (outcome == Outcome::Err).then_some(now),
                boundary: None,
            };
            w.files.insert(PathBuf::from(report_path(u)), report_text(&r).into_bytes());
        }
    }

    pub fn write_report(&self, r: &Report) {
        self.w().files.insert(PathBuf::from(report_path(r.unit)), report_text(r).into_bytes());
    }

    pub fn report(&self, u: Unit) -> Option<Report> {
        let w = self.0.borrow();
        let b = w.files.get(Path::new(report_path(u)))?;
        Report::parse(std::str::from_utf8(b).unwrap()).ok()
    }

    pub fn link(&self, name: &str) -> Option<String> {
        self.0.borrow().links.get(&PathBuf::from(INSTALL).join(name)).cloned()
    }

    pub fn restarts(&self, u: Unit) -> u32 {
        self.0.borrow().units[u.index()].restarted_count
    }

    pub fn advance(&self, ms: u64) {
        self.w().now_ms += ms;
    }

    /// One round with the snapshot at [`CONTROL`].
    pub fn round(&self, cfg: &Config, now_flag: bool) -> Summary {
        self.try_round(cfg, now_flag).unwrap()
    }

    pub fn try_round(
        &self,
        cfg: &Config,
        now_flag: bool,
    ) -> Result<Summary, sn46_updater::round::RoundError> {
        {
            let mut w = self.w();
            w.hashed.clear();
            w.self_tested.clear();
        }
        let input = RoundInput {
            config: cfg,
            root: kit().root_public(),
            dev: false,
            now_flag,
            snapshot_url: CONTROL.into(),
        };
        let out = run_round(self, &input);
        let w = self.0.borrow();
        assert!(w.violations.is_empty(), "invariant violated: {:?}", w.violations);
        out
    }

    fn mutate(&self) {
        let mut w = self.w();
        if let Some(n) = w.crash_in {
            if n == 0 {
                w.crash_in = None;
                drop(w);
                std::panic::panic_any(Crash);
            }
            w.crash_in = Some(n - 1);
        }
    }

    fn version_of_path(path: &Path) -> Option<(u32, String)> {
        let rest = path.strip_prefix(INSTALL).ok()?;
        let mut c = rest.components();
        let v = c.next()?.as_os_str().to_str()?.parse().ok()?;
        let name = c.next()?.as_os_str().to_str()?.to_owned();
        c.next().is_none().then_some((v, name))
    }

    /// Invariant 4: what runs is genuine and was hashed this round after its last write.
    fn check_runnable(&self, w: &mut World, path: &Path) -> Option<u32> {
        let Some((v, name)) = Self::version_of_path(path) else {
            w.violations.push(format!("runs a binary outside a version dir: {}", path.display()));
            return None;
        };
        if !w.hashed.contains(path) {
            w.violations.push(format!("runs {} without verifying it this round", path.display()));
        }
        if w.files.get(path) != Some(&binary(&name, v)) {
            w.violations.push(format!("runs a binary that is not genuine: {}", path.display()));
        }
        Some(v)
    }

    fn persisted(w: &World) -> Option<State> {
        State::parse(std::str::from_utf8(w.files.get(Path::new(STATE))?).ok()?).ok()
    }
}

impl Default for Mem {
    fn default() -> Self {
        Self::new()
    }
}

/// The payload of a simulated crash.
#[derive(Debug)]
pub struct Crash;

impl Host for Mem {
    type Guard = Guard;

    fn now_ms(&self) -> u64 {
        self.0.borrow().now_ms
    }
    fn read(&self, path: &Path, max: u64) -> Result<Vec<u8>, HostError> {
        let w = self.0.borrow();
        let b = w.files.get(path).ok_or_else(|| HostError("missing".into()))?;
        if b.len() as u64 > max { Err(HostError("too large".into())) } else { Ok(b.clone()) }
    }
    fn write_atomic(&self, path: &Path, bytes: &[u8]) -> Result<(), HostError> {
        self.mutate();
        let mut w = self.w();
        if path == Path::new(STATE) {
            let text = std::str::from_utf8(bytes).unwrap_or("");
            if State::parse(text).is_err() {
                w.violations.push(format!("wrote a state that does not parse: {text}"));
            }
        }
        w.hashed.remove(path);
        w.files.insert(path.to_path_buf(), bytes.to_vec());
        Ok(())
    }
    fn mtime_secs(&self, path: &Path) -> Option<u64> {
        let w = self.0.borrow();
        if let Some(m) = w.mtimes.get(path) {
            return Some(*m);
        }
        w.files.contains_key(path).then_some(1)
    }
    fn read_link(&self, path: &Path) -> Option<String> {
        self.0.borrow().links.get(path).cloned()
    }
    fn symlink_atomic(&self, link: &Path, target: &str) -> Result<(), HostError> {
        self.mutate();
        let mut w = self.w();
        let previous = Path::new(INSTALL).join("updater/previous");
        if link == previous && w.fallback_fails {
            return Err(HostError("updater/previous: read-only".into()));
        }
        let restore = w.links.get(&previous).map(String::as_str) == Some(target);
        if link == Path::new(INSTALL).join("updater/current") && !restore {
            // The updater that is replaced is the fallback already, unless it was revoked.
            let old = w.links.get(link).cloned();
            let old_v: u32 =
                old.as_deref().unwrap_or("").trim_start_matches("../").parse().unwrap_or(0);
            let revoked = Self::persisted(&w).is_some_and(|s| s.is_revoked(old_v));
            if old.is_some()
                && old.as_deref() != Some(target)
                && !revoked
                && w.links.get(&previous) != old.as_ref()
            {
                w.violations
                    .push(format!("updater switched to {target}, {old:?} not the fallback"));
            }
            // Invariant 7: the updater is switched only to a steady current that self-tested.
            let v: u32 = target.trim_start_matches("../").parse().unwrap_or(0);
            let steady = matches!(Self::persisted(&w).map(|s| s.phase),
                Some(Phase::Steady { current }) if current == v);
            if !steady || !w.self_tested.contains(&v) {
                w.violations.push(format!("updater switched to {v} without steady + self-test"));
            }
        }
        w.log.push(format!("link {} -> {target}", link.display()));
        w.links.insert(link.to_path_buf(), target.to_owned());
        Ok(())
    }
    fn list_dir(&self, dir: &Path, max: usize) -> Result<Vec<String>, HostError> {
        let w = self.0.borrow();
        let mut names: Vec<String> = w
            .files
            .keys()
            .filter_map(|p| p.strip_prefix(dir).ok())
            .filter_map(|rest| rest.components().next())
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        names.dedup();
        names.truncate(max);
        Ok(names)
    }
    fn make_dir(&self, _: &Path) -> Result<(), HostError> {
        Ok(())
    }
    fn rename(&self, from: &Path, to: &Path) -> Result<(), HostError> {
        self.mutate();
        let mut w = self.w();
        let moved: Vec<PathBuf> = w.files.keys().filter(|p| p.starts_with(from)).cloned().collect();
        if moved.is_empty() {
            return Err(HostError("missing".into()));
        }
        for p in moved {
            let body = w.files.remove(&p).unwrap();
            let rest = p.strip_prefix(from).unwrap();
            let dest = if rest.as_os_str().is_empty() { to.to_path_buf() } else { to.join(rest) };
            w.hashed.remove(&dest);
            w.files.insert(dest, body);
        }
        Ok(())
    }
    fn remove_all(&self, path: &Path) -> Result<(), HostError> {
        self.mutate();
        let mut w = self.w();
        w.files.retain(|p, _| !p.starts_with(path));
        if w.links.remove(path).is_some() {
            w.log.push(format!("unlink {}", path.display()));
        }
        Ok(())
    }
    fn sha256_file(&self, path: &Path, max: u64) -> Result<[u8; 32], HostError> {
        let bytes = self.read(path, max)?;
        self.w().hashed.insert(path.to_path_buf());
        Ok(sn46_hop::crypto::sha256(&bytes))
    }
    fn fetch(&self, argv: &[String]) -> Result<(), HostError> {
        self.mutate();
        let mut w = self.w();
        let [_, url, out] = argv else { return Err(HostError("argv".into())) };
        let body = w.served.get(url).cloned();
        w.log.push(format!("fetch {url}"));
        if let Some(u) = w.disable_in_fetch.take() {
            w.enabled[u.index()] = false;
            w.files.remove(Path::new(report_path(u)));
            let restarted_count = w.units[u.index()].restarted_count;
            w.units[u.index()] = UnitSim { restarted_count, ..UnitSim::default() };
        }
        match body {
            Some(b) if !w.fetch_fails => {
                w.hashed.remove(Path::new(out));
                w.files.insert(PathBuf::from(out), b);
                Ok(())
            }
            _ => {
                w.now_ms += w.fetch_hangs_ms;
                Err(HostError("404".into()))
            }
        }
    }
    fn unpack(&self, tarball_path: &Path, into: &Path) -> Result<(), HostError> {
        self.mutate();
        let mut w = self.w();
        let bytes = w.files.get(tarball_path).cloned().ok_or_else(|| HostError("no".into()))?;
        let v = (1..=9).find(|v| tarball(*v) == bytes).ok_or_else(|| HostError("bad".into()))?;
        let dir = into.join(bundle_name());
        for name in sn46_updater::release::BINARIES {
            w.files.insert(dir.join(name), binary(name, v));
        }
        w.files.insert(dir.join("VERSION"), v.to_string().into_bytes());
        Ok(())
    }
    fn run(&self, argv: &[String]) -> Result<(i32, Vec<u8>), HostError> {
        let mut w = self.w();
        let Some(v) = self.check_runnable(&mut w, Path::new(&argv[0])) else {
            return Err(HostError("no".into()));
        };
        w.log.push(format!("run {}", argv.join(" ")));
        match argv.get(1).map(String::as_str) {
            Some("--formats") => {
                let n = w.formats.get(&v).copied().unwrap_or(1);
                Ok((0, format!("{n}\n").into_bytes()))
            }
            Some("--self-test") => {
                let ok = w.self_test_ok.get(&v).copied().unwrap_or(true);
                if ok {
                    w.self_tested.insert(v);
                }
                Ok((if ok { 0 } else { 1 }, Vec::new()))
            }
            _ => Ok((2, Vec::new())),
        }
    }
    fn preflight(&self, argv: &[String]) -> Result<i32, HostError> {
        let mut w = self.w();
        let Some(v) = self.check_runnable(&mut w, Path::new(&argv[0])) else {
            return Err(HostError("no".into()));
        };
        w.log.push(format!("preflight {}", argv.join(" ")));
        Ok(w.preflight.get(&v).copied().unwrap_or(0))
    }
    fn restart(&self, unit: Unit) -> Result<(), HostError> {
        self.mutate();
        let mut w = self.w();
        let i = unit.index();
        let v = w
            .links
            .get(&PathBuf::from(INSTALL).join("current"))
            .and_then(|t| t.parse::<u32>().ok())
            .unwrap_or(0);
        let path = PathBuf::from(INSTALL).join(v.to_string()).join("sn46-signer");
        self.check_runnable(&mut w, &path);
        check_restart(&mut w, unit, v);
        w.log.push(format!("restart {} onto {v}", unit.name()));
        if w.restart_fails {
            return Err(HostError("restart failed".into()));
        }
        let now = w.now_ms;
        // A version this chain's runtime was not made for exits 78 at its start, before any
        // report: systemd holds the unit as failed and does not start it again.
        let starts = w.behaviour.get(&v) != Some(&Behaviour::CannotStart);
        let other = w.units[i].running != Some(v);
        let sim = &mut w.units[i];
        sim.running = starts.then_some(v);
        sim.failed = !starts;
        sim.started_ms = now;
        sim.busy = false;
        if other {
            sim.overruns = 0;
        }
        sim.restarted_count += 1;
        if !starts {
            w.files.remove(Path::new(report_path(unit)));
        }
        Ok(())
    }
    fn is_enabled(&self, unit: Unit) -> bool {
        self.0.borrow().enabled[unit.index()]
    }
    fn is_failed(&self, unit: Unit) -> bool {
        self.0.borrow().units[unit.index()].failed
    }
    fn try_lock(&self, path: &Path) -> Result<Lock<Guard>, HostError> {
        let unit = Unit::ALL.into_iter().find(|u| Path::new(lock_path(*u)) == path).unwrap();
        let mut w = self.w();
        let sim = &mut w.units[unit.index()];
        if sim.running.is_none() {
            return Ok(Lock::Absent);
        }
        if sim.busy || self.1[unit.index()].get() {
            return Ok(Lock::Busy);
        }
        self.1[unit.index()].set(true);
        Ok(Lock::Taken(Guard(self.1.clone(), unit.index())))
    }
}

/// Invariants 1, 2 and 5 at the moment of a restart.
fn check_restart(w: &mut World, unit: Unit, v: u32) {
    let sim = w.units[unit.index()].clone();
    if sim.busy {
        w.violations.push(format!("restarted {} while its tick held the lock", unit.name()));
    }
    let Some(state) = Mem::persisted(w) else { return };
    if let Phase::Switching(s) = &state.phase {
        if state.is_revoked(s.to) || state.is_failed(s.to) || s.to != v {
            w.violations.push(format!("restart onto {v}, a revoked or failed target"));
        }
        let report = w
            .files
            .get(Path::new(report_path(unit)))
            .and_then(|b| Report::parse(std::str::from_utf8(b).ok()?).ok());
        let healthy = sim.running.is_some_and(|r| {
            w.behaviour.get(&r).copied().unwrap_or(Behaviour::Good) == Behaviour::Good
                && !state.is_revoked(r)
                && !state.is_failed(r)
        });
        let fresh = report.filter(|r| r.fresh(w.now_ms, sn46_updater::REPORT_SLACK_MS));
        if s.kind == Kind::Update
            && healthy
            && fresh.is_some_and(|r| r.activity == Activity::Busy || !r.restart_ok)
        {
            w.violations.push(format!("update restarted a healthy {} mid-tick", unit.name()));
        }
    } else {
        w.violations.push("a restart outside Switching".into());
    }
}

/// One simulated stretch of time: each running unit ticks as its version behaves.
pub fn simulate(m: &Mem, dt_ms: u64, busy: [bool; 2]) {
    let mut w = m.w();
    w.now_ms += dt_ms;
    let now = w.now_ms;
    for u in Unit::ALL {
        let i = u.index();
        let Some(v) = w.units[i].running else { continue };
        let b = w.behaviour.get(&v).copied().unwrap_or(Behaviour::Good);
        let near = now % EPOCH_MS > EPOCH_MS - sn46_updater::TICK_MAX_MS - 60_000;
        let started_epoch = w.units[i].started_ms / EPOCH_MS;
        let epoch = now / EPOCH_MS;
        w.units[i].busy = busy[i] && !m.1[i].get();
        w.units[i].restart_ok = !near;
        if b == Behaviour::Overrun {
            // The tick ran past its bound: exit 75, and systemd started the next process five
            // seconds later, which took the count over and has ended no tick yet.
            w.units[i].overruns += 1;
            let r = Report {
                rev: rev(v),
                unit: u,
                activity: Activity::Busy,
                phase_since_ms: now - 1_000,
                last: None,
                restart_ok: false,
                overruns: w.units[i].overruns,
                failing_since_ms: None,
                boundary: None,
            };
            w.files.insert(PathBuf::from(report_path(u)), report_text(&r).into_bytes());
        }
        if b == Behaviour::Silent || b == Behaviour::Overrun {
            continue;
        }
        let outcome = if b == Behaviour::ErrTicks { Outcome::Err } else { Outcome::Ok };
        let decides = epoch > started_epoch && b != Behaviour::NeverDecides;
        let boundary = decides.then(|| match (b, u) {
            (Behaviour::BoundaryErr, Unit::Signer) => {
                let ok = Some(Outcome::Ok);
                let (audit, send) = (Some(Outcome::Err), Some(Sent::Ok));
                let decided = Decided::Signer { close: ok, audit, send };
                Boundary { epoch, decided }
            }
            (Behaviour::BoundaryErr, Unit::Watchdog) => whole(u, epoch, Outcome::Err),
            _ => whole(u, epoch, outcome),
        });
        let r = Report {
            rev: rev(v),
            unit: u,
            activity: if w.units[i].busy { Activity::Busy } else { Activity::Wait },
            phase_since_ms: now - 1_000,
            last: Some((outcome, now - 2_000)),
            restart_ok: !near,
            overruns: 0,
            // A version whose every tick fails has failed since its first, right after its start.
            failing_since_ms: (outcome == Outcome::Err)
                .then(|| w.units[i].started_ms.min(now - 2_000)),
            boundary,
        };
        w.files.insert(PathBuf::from(report_path(u)), report_text(&r).into_bytes());
    }
}
