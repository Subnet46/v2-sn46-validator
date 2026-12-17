//! The driver: one round reads the facts, runs [`step`], persists the state it returns, then
//! performs its effect through the [`Host`] and feeds the result back, until the step is done.

use std::path::{Path, PathBuf};

use sn46_types::release::{ReleaseRecord, Verified};

use crate::config::Config;
use crate::host::{Host, HostError, Lock};
use crate::release::{self, BINARIES, Meta};
use crate::report::{REPORT_BYTES_MAX, Report};
use crate::state::{STATE_BYTES_MAX, State, StateError, Unit};
use crate::step::{Effect, Installed, Local, LockSeen, Note, Preflight, Probes, step};
use crate::{EFFECTS_PER_ROUND_MAX, EXIT_CONFIG};

/// After this long in a round no download or preflight starts. Counted from after the snapshot's
/// fetch, which may take the download command's whole 300 s when control hangs: a rollback's
/// preflight must still start then. The fetch, the budget and one more download and preflight
/// end inside the unit's `TimeoutStartSec` of 1,800 s.
pub const ROUND_BUDGET_MS: u64 = 120_000;
/// Version directories looked at.
pub const VERSIONS_LISTED_MAX: usize = 64;

/// Where a unit's report, lock and config are.
pub const fn report_path(unit: Unit) -> &'static str {
    match unit {
        Unit::Signer => "/run/sn46-signer/report",
        Unit::Watchdog => "/run/sn46-watchdog/report",
    }
}
pub const fn lock_path(unit: Unit) -> &'static str {
    match unit {
        Unit::Signer => "/run/sn46-signer/tick.lock",
        Unit::Watchdog => "/run/sn46-watchdog/check.lock",
    }
}
pub const fn unit_config(unit: Unit) -> &'static str {
    match unit {
        Unit::Signer => "/etc/sn46/signer.toml",
        Unit::Watchdog => "/etc/sn46/watchdog.toml",
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RoundError {
    #[error("the state file: {0}")]
    State(#[from] StateError),
    #[error("{0}")]
    Host(#[from] HostError),
    #[error("the state file is not UTF-8")]
    Text,
    #[error("install_dir/current names no version: no install to adopt")]
    Adopt,
}

/// What a round is run with besides the config.
#[derive(Debug, Clone)]
pub struct RoundInput<'a> {
    pub config: &'a Config,
    pub root: [u8; 32],
    pub dev: bool,
    pub now_flag: bool,
    pub snapshot_url: String,
}

/// What a round did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    pub state: State,
    pub notes: Vec<Note>,
    pub effects: u32,
}

struct Paths {
    install: PathBuf,
    state: PathBuf,
}

impl Paths {
    fn new(c: &Config) -> Self {
        Self { install: PathBuf::from(&c.install_dir), state: PathBuf::from(&c.state_file) }
    }
    fn version(&self, v: u32) -> PathBuf {
        self.install.join(v.to_string())
    }
    fn binary(&self, v: u32, name: &str) -> String {
        self.version(v).join(name).display().to_string()
    }
}

/// The version a link names (`<v>` or `../<v>`).
fn link_version(host: &impl Host, link: &Path) -> Option<u32> {
    let target = host.read_link(link)?;
    let name = target.strip_prefix("../").unwrap_or(&target);
    (!name.is_empty() && name.bytes().all(|b| b.is_ascii_digit())).then_some(())?;
    name.parse().ok()
}

/// The persisted state; a missing file is a first run (adopting what `current` points at), an
/// unreadable or malformed one an error: the failed and revoked history is never reset.
pub fn load_state(host: &impl Host, config: &Config) -> Result<State, RoundError> {
    let paths = Paths::new(config);
    match host.read(&paths.state, STATE_BYTES_MAX) {
        Ok(bytes) => {
            let text = String::from_utf8(bytes).map_err(|_| RoundError::Text)?;
            Ok(State::parse(&text)?)
        }
        Err(_) if host.mtime_secs(&paths.state).is_none() => {
            // Only no `current` at all is a first install. A version whose meta file is gone or
            // broken is adopted all the same: it does not verify, so its data format cannot be
            // read and nothing replaces it (an alarm every round). A link that names no version,
            // or version 0 (no release has it: 0 is the state's word for a first install), is no
            // install the updater can adopt.
            let link = paths.install.join("current");
            let current = match (host.read_link(&link), link_version(host, &link)) {
                (None, _) => 0,
                (Some(_), Some(v)) if v != 0 => v,
                (Some(_), _) => return Err(RoundError::Adopt),
            };
            let state = State::first(current);
            save_state(host, &paths, &state)?;
            Ok(state)
        }
        Err(e) => Err(e.into()),
    }
}

fn save_state(host: &impl Host, paths: &Paths, s: &State) -> Result<(), RoundError> {
    if let Some(dir) = paths.state.parent() {
        host.make_dir(dir)?;
    }
    host.write_atomic(&paths.state, s.to_text().as_bytes())?;
    Ok(())
}

fn read_meta(host: &impl Host, paths: &Paths, v: u32) -> Option<Meta> {
    let bytes =
        host.read(&paths.version(v).join(release::META_FILE), release::META_BYTES_MAX).ok()?;
    let meta = Meta::parse(std::str::from_utf8(&bytes).ok()?)?;
    (meta.version == v).then_some(meta)
}

/// The snapshot through the download command; `None` on any failure (it only disables new
/// updates, downloads and new revocations).
fn fetch_snapshot(host: &impl Host, input: &RoundInput<'_>) -> Option<Verified> {
    let dir = Path::new(&input.config.state_file).parent()?;
    let part = dir.join("snapshot.part");
    host.make_dir(dir).ok()?;
    host.remove_all(&part).ok()?;
    let argv = fetch_argv(input.config, &input.snapshot_url, &part);
    let fetched =
        host.fetch(&argv).and_then(|()| host.read(&part, release::SNAPSHOT_FILE_BYTES_MAX));
    let _ = host.remove_all(&part); // Best effort: the next round removes it first anyway.
    release::trusted_records(&fetched.ok()?, &input.root, input.dev)
}

fn fetch_argv(c: &Config, url: &str, out: &Path) -> Vec<String> {
    let out = out.display().to_string();
    c.fetch_cmd.iter().map(|a| a.replace("{url}", url).replace("{out}", &out)).collect()
}

/// The facts gathered before every step.
struct Facts<'a> {
    config: &'a Config,
    snapshot: Option<Verified>,
    spread_offset_secs: u64,
    now_flag: bool,
    probation_max_ms: u64,
    /// The auditor's deployment file as the signer's config names it.
    audit_config: Option<String>,
}

fn gather(host: &impl Host, paths: &Paths, f: &Facts<'_>) -> Local {
    // Asked again before every step: a unit the operator disabled during the round (the fetch
    // alone may take minutes) is never restarted on the strength of an earlier answer.
    let units = managed_units(host, f.config);
    let mut installed: Vec<Installed> = host
        .list_dir(&paths.install, VERSIONS_LISTED_MAX)
        .unwrap_or_default()
        .iter()
        .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .filter_map(|n| n.parse::<u32>().ok())
        .filter_map(|v| read_meta(host, paths, v).map(|m| Installed { version: v, rev: m.rev }))
        .collect();
    installed.sort_by_key(|i| i.version);
    let report = |u: Unit| {
        let bytes = host.read(Path::new(report_path(u)), REPORT_BYTES_MAX).ok()?;
        Report::parse(std::str::from_utf8(&bytes).ok()?).ok().filter(|r| r.unit == u)
    };
    let failed = Unit::ALL.map(|u| units.contains(&u) && host.is_failed(u));
    let configs = [Some(unit_config(Unit::Signer)), Some(unit_config(Unit::Watchdog))];
    let configs = [configs.as_slice(), &[f.audit_config.as_deref(), Some("/etc/sn46")]].concat();
    let updater = paths.install.join("updater");
    let restored = host.read(&updater.join("restored"), 64).ok();
    Local {
        now_ms: host.now_ms(),
        units,
        reports: Unit::ALL.map(report),
        failed,
        installed,
        current_link: link_version(host, &paths.install.join("current")),
        updater_link: link_version(host, &updater.join("current")),
        updater_previous_link: link_version(host, &updater.join("previous")),
        updater_restored: restored
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|t| t.trim().parse().ok()),
        config_mtime: preflight_stamp(host, &configs),
        spread_offset_secs: f.spread_offset_secs,
        now_flag: f.now_flag,
        probation_max_ms: f.probation_max_ms,
        snapshot: f.snapshot.clone(),
    }
}

/// What a `blocked-config` mark is tied to: the newest change to a preflight input this sandbox
/// can see (the unit configs, the auditor's as the signer's names it, `/etc/sn46` itself), or
/// the start of the current hour, whichever is later. The key files are hidden from the updater,
/// so a repaired key or permission is noticed at the next hour: a blocked release's `--check` is
/// retried hourly.
fn preflight_stamp(host: &impl Host, configs: &[Option<&str>]) -> u64 {
    let seen =
        configs.iter().flatten().filter_map(|c| host.mtime_secs(Path::new(c))).max().unwrap_or(0);
    let secs = host.now_ms().checked_div(1_000).unwrap_or(0);
    let hour = secs.saturating_sub(secs.checked_rem(RETRY_BLOCKED_SECS).unwrap_or(0));
    seen.max(hour)
}

/// How often a release blocked by `--check` is checked again with no visible input change.
pub const RETRY_BLOCKED_SECS: u64 = 3_600;

fn managed_units(host: &impl Host, c: &Config) -> Vec<Unit> {
    c.units().unwrap_or_else(|| Unit::ALL.into_iter().filter(|u| host.is_enabled(*u)).collect())
}

/// One round. Errors only when the state cannot be read or written; everything else the
/// machine does is a probe result the step decides on.
pub fn run_round<H: Host>(host: &H, input: &RoundInput<'_>) -> Result<Summary, RoundError> {
    let paths = Paths::new(input.config);
    let mut state = load_state(host, input.config)?;
    let text = |file: &str| {
        let bytes = host.read(Path::new(file), crate::config::CONFIG_BYTES_MAX).ok()?;
        String::from_utf8(bytes).ok()
    };
    let hotkey = text(&input.config.validator_hotkey_file).and_then(|t| crate::config::hotkey(&t));
    let signer = text(unit_config(Unit::Signer));
    let facts = Facts {
        config: input.config,
        snapshot: fetch_snapshot(host, input),
        spread_offset_secs: crate::config::spread_offset_secs(
            hotkey.as_deref(),
            input.config.spread_secs,
        ),
        now_flag: input.now_flag,
        probation_max_ms: input.config.probation_max_secs.saturating_mul(1_000),
        audit_config: signer.and_then(|t| crate::config::audit_config(&t)),
    };
    // The budget of the local work starts once the snapshot is in, or was given up on.
    let started_ms = host.now_ms();
    let mut ex = Executor {
        host,
        paths: &paths,
        config: input.config,
        audit_config: facts.audit_config.as_deref(),
        guards: [None, None],
    };
    let mut probes = Probes::default();
    let mut notes: Vec<Note> = Vec::new();
    let mut effects = 0;
    let mut units: Option<Vec<Unit>> = None;
    while effects < EFFECTS_PER_ROUND_MAX {
        let local = gather(host, &paths, &facts);
        // A preflight checked the units managed then: another set is checked again.
        if units.as_ref().is_some_and(|u| *u != local.units) {
            probes.preflight.clear();
        }
        units = Some(local.units.clone());
        let out = step(&state, &local, &probes);
        for n in out.notes {
            if !notes.contains(&n) {
                notes.push(n);
            }
        }
        if out.state != state {
            save_state(host, &paths, &out.state)?;
            state = out.state;
        }
        if out.effect == Effect::Done {
            break;
        }
        // A download or preflight may take minutes: none starts late in the round, so the
        // round ends well inside the unit's TimeoutStartSec (the next round goes on).
        let long = matches!(out.effect, Effect::Download(_) | Effect::Preflight(_));
        if long && host.now_ms().saturating_sub(started_ms) > ROUND_BUDGET_MS {
            break;
        }
        ex.perform(&mut probes, &local, out.effect);
        effects = effects.saturating_add(1);
    }
    debug_assert!(effects <= EFFECTS_PER_ROUND_MAX);
    Ok(Summary { state, notes, effects })
}

struct Executor<'a, H: Host> {
    host: &'a H,
    paths: &'a Paths,
    config: &'a Config,
    /// The auditor's deployment file the signer runs its auditor with.
    audit_config: Option<&'a str>,
    guards: [Option<H::Guard>; 2],
}

impl<H: Host> Executor<'_, H> {
    fn perform(&mut self, p: &mut Probes, local: &Local, effect: Effect) {
        match effect {
            Effect::Verify(v) => {
                p.verified.insert(v, self.verify(v));
            }
            Effect::Download(r) => {
                p.downloaded.insert(r.version(), self.download(&r));
                // Verified again where it now lies, before anything of it runs.
                p.verified.remove(&r.version());
            }
            Effect::Formats(v) => {
                p.formats.insert(v, self.formats(p, v));
            }
            Effect::Preflight(v) => {
                p.preflight.insert(v, self.preflight(p, local, v));
            }
            Effect::TryLock(u) => self.lock(p, u),
            Effect::Link(v) => {
                let ok =
                    self.host.symlink_atomic(&self.paths.install.join("current"), &v.to_string());
                p.linked.insert(v, ok.is_ok());
            }
            Effect::Restart(u) => self.restart(p, local, u),
            Effect::SelfTest(v) => {
                p.self_test.insert(v, self.self_test(p, v));
            }
            Effect::UpdaterFallback(v) => {
                // A link that could not be moved is seen as it is, and tried again next round.
                let _ = self.updater_fallback(v);
                p.fallback.insert(v);
            }
            Effect::LinkUpdater(v) => p.updater_linked = Some(self.link_updater(v).is_ok()),
            Effect::Prune(versions) => {
                for v in versions {
                    // Best effort: a directory left behind is pruned by a later round.
                    let _ = self.host.remove_all(&self.paths.version(v));
                    p.verified.remove(&v);
                }
                p.pruned = true;
            }
            Effect::Done => {}
        }
    }

    /// Every binary of `v` against the digests written when it was downloaded and checked.
    fn verify(&self, v: u32) -> bool {
        let Some(meta) = read_meta(self.host, self.paths, v) else { return false };
        BINARIES.iter().zip(&meta.digests).all(|(name, digest)| {
            let path = self.paths.version(v).join(name);
            self.host.sha256_file(&path, release::ARTIFACT_BYTES_MAX).is_ok_and(|d| d == *digest)
        })
    }

    fn run_verified(&self, p: &Probes, v: u32, argv: &[String]) -> Option<(i32, Vec<u8>)> {
        // The invariant, held here too: nothing of `v` runs unless verified this round.
        let verified = p.verified.get(&v) == Some(&true);
        debug_assert!(verified, "a binary runs only after its digest verified");
        if !verified {
            return None;
        }
        self.host.run(argv).ok()
    }

    fn formats(&self, p: &Probes, v: u32) -> Option<u32> {
        let argv = [self.paths.binary(v, "sn46-signer"), "--formats".to_owned()];
        let (code, out) = self.run_verified(p, v, &argv)?;
        (code == 0).then_some(())?;
        let text = String::from_utf8(out).ok()?;
        let n = text.trim();
        (!n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())).then_some(())?;
        n.parse().ok()
    }

    fn preflight(&self, p: &Probes, local: &Local, v: u32) -> Preflight {
        let verified = p.verified.get(&v) == Some(&true);
        debug_assert!(verified, "a binary runs only after its digest verified");
        if !verified {
            return Preflight::Failed;
        }
        let mut checks: Vec<Vec<String>> = local
            .units
            .iter()
            .map(|u| {
                let signer = self.paths.binary(v, "sn46-signer");
                [signer.as_str(), unit_config(*u), "--role", u.role(), "--check"]
                    .map(str::to_owned)
                    .to_vec()
            })
            .collect();
        // The auditor's file is the one the signer's config names: another path there is the
        // one every audit will read. Not named, or named in a way the updater does not read
        // (the signer's own check takes an empty path): no auditor was checked, and a release
        // whose every audit would fail is not switched to. The operator fixes the config.
        if local.units.contains(&Unit::Signer) {
            let Some(config) = self.audit_config else { return Preflight::Blocked };
            let audit = self.paths.binary(v, "sn46-audit");
            checks.push([audit.as_str(), config, "--check"].map(str::to_owned).to_vec());
        }
        let mut result = Preflight::Ok;
        for argv in &checks {
            match self.host.preflight(argv) {
                Ok(0) => {}
                Ok(EXIT_CONFIG) => return Preflight::Blocked,
                Ok(_) | Err(_) => result = Preflight::Failed,
            }
        }
        result
    }

    fn lock(&mut self, p: &mut Probes, u: Unit) {
        let seen = match self.host.try_lock(Path::new(lock_path(u))) {
            Ok(Lock::Taken(g)) => {
                if let Some(slot) = self.guards.get_mut(u.index()) {
                    *slot = Some(g);
                }
                LockSeen::Taken
            }
            Ok(Lock::Busy) => LockSeen::Busy,
            Ok(Lock::Absent) => LockSeen::Absent,
            Err(_) => LockSeen::Error,
        };
        if let Some(slot) = p.lock.get_mut(u.index()) {
            *slot = Some(seen);
        }
    }

    fn restart(&mut self, p: &mut Probes, local: &Local, u: Unit) {
        let Some(v) = local.current_link else { return };
        let verified = p.verified.get(&v) == Some(&true);
        debug_assert!(verified, "a binary runs only after its digest verified");
        let ok = verified && self.host.restart(u).is_ok();
        p.restarted.insert((u.index(), v), ok);
        // The lock goes with the restart: the new process takes it for its first tick.
        if let Some(slot) = self.guards.get_mut(u.index()) {
            *slot = None;
        }
        if let Some(slot) = p.lock.get_mut(u.index()) {
            *slot = None;
        }
    }

    fn self_test(&self, p: &Probes, v: u32) -> bool {
        let argv = [
            self.paths.binary(v, "sn46-updater"),
            "--self-test".to_owned(),
            "--state".to_owned(),
            self.config.state_file.clone(),
        ];
        self.run_verified(p, v, &argv).is_some_and(|(code, _)| code == 0)
    }

    fn link_updater(&self, v: u32) -> Result<(), HostError> {
        let dir = self.paths.install.join("updater");
        self.host.make_dir(&dir)?;
        self.host.symlink_atomic(&dir.join("current"), &format!("../{v}"))
    }

    /// `updater/previous` names `v`, or is gone.
    fn updater_fallback(&self, v: Option<u32>) -> Result<(), HostError> {
        let dir = self.paths.install.join("updater");
        self.host.make_dir(&dir)?;
        match v {
            Some(v) => self.host.symlink_atomic(&dir.join("previous"), &format!("../{v}")),
            None => self.host.remove_all(&dir.join("previous")),
        }
    }

    fn download(&self, r: &ReleaseRecord) -> bool {
        let part = self.paths.install.join(format!(".{}.part", r.version()));
        let ok = self.download_into(r, &part).is_some();
        let _ = self.host.remove_all(&part); // Best effort: removed again before a download.
        ok
    }

    /// `SHA256SUMS` against the record, the tarball against `SHA256SUMS`, then unpack, digest
    /// each binary, write the meta file, and rename the directory into place.
    fn download_into(&self, r: &ReleaseRecord, part: &Path) -> Option<()> {
        let h = self.host;
        (r.url().ends_with('/')).then_some(())?;
        h.remove_all(part).ok()?;
        h.make_dir(&part.join("unpacked")).ok()?;
        let sums = part.join("SHA256SUMS");
        h.fetch(&fetch_argv(self.config, &format!("{}SHA256SUMS", r.url()), &sums)).ok()?;
        (h.sha256_file(&sums, release::SUMS_BYTES_MAX).ok()? == *r.artifact()).then_some(())?;
        let text = String::from_utf8(h.read(&sums, release::SUMS_BYTES_MAX).ok()?).ok()?;
        let tar_name = format!("{}.tar.gz", release::bundle_name());
        let want = release::sums_digest(&text, &tar_name)?;
        let tar = part.join(&tar_name);
        h.fetch(&fetch_argv(self.config, &format!("{}{tar_name}", r.url()), &tar)).ok()?;
        (h.sha256_file(&tar, release::ARTIFACT_BYTES_MAX).ok()? == want).then_some(())?;
        h.unpack(&tar, &part.join("unpacked")).ok()?;
        let bundle = part.join("unpacked").join(release::bundle_name());
        let mut digests = [[0u8; 32]; 3];
        for (slot, name) in digests.iter_mut().zip(BINARIES) {
            *slot = h.sha256_file(&bundle.join(name), release::ARTIFACT_BYTES_MAX).ok()?;
        }
        let meta = Meta { version: r.version(), rev: *r.git_rev(), digests };
        h.write_atomic(&bundle.join(release::META_FILE), meta.to_text().as_bytes()).ok()?;
        let dest = self.paths.version(r.version());
        h.remove_all(&dest).ok()?;
        h.rename(&bundle, &dest).ok()
    }
}

/// `--self-test`: the state file parses and one dry step runs on it.
pub fn self_test(host: &impl Host, state_file: &Path) -> Result<(), RoundError> {
    let bytes = host.read(state_file, STATE_BYTES_MAX)?;
    let text = String::from_utf8(bytes).map_err(|_| RoundError::Text)?;
    let state = State::parse(&text)?;
    let out = step(&state, &Local::empty(host.now_ms()), &Probes::default());
    debug_assert!(State::parse(&out.state.to_text()).is_ok());
    Ok(())
}

/// Whether the fallback should restore the previous updater, given the failed round's result
/// (systemd's `MONITOR_SERVICE_RESULT`, or the unit's `Result` on systemd before 251): only when
/// the binary itself failed (exited non-zero, was killed by a signal or dumped core) or the
/// fallback is run by hand (`None`). A
/// round stopped for taking too long (`timeout`, a slow download) says nothing against the
/// updater; restoring then would mark a good updater as never to be taken again.
pub fn restore_for(result: Option<&str>) -> bool {
    matches!(result, None | Some("exit-code" | "signal" | "core-dump"))
}

/// `--restore-updater` (the fallback unit, run from `updater/previous`): `updater/current` goes
/// back to `updater/previous`, and the version left is recorded so it is not switched to again.
pub fn restore_updater(host: &impl Host, config: &Config) -> Result<bool, RoundError> {
    let dir = PathBuf::from(&config.install_dir).join("updater");
    let Some(previous) = host.read_link(&dir.join("previous")) else { return Ok(false) };
    let current = host.read_link(&dir.join("current"));
    if current.as_deref() == Some(previous.as_str()) {
        return Ok(false);
    }
    if let Some(left) = link_version(host, &dir.join("current")) {
        host.write_atomic(&dir.join("restored"), format!("{left}\n").as_bytes())?;
    }
    host.symlink_atomic(&dir.join("current"), &previous)?;
    Ok(true)
}
