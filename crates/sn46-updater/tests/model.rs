//! The model test: random sequences of reports, clock steps, busy locks, fetch, restart and
//! preflight failures, snapshots (some unreadable), new releases, revocations, tampered
//! binaries and crashes between effects, over `step` and the in-memory host.
//!
//! Checked at the moment of each effect by the host (a violation fails the test):
//! 1. no restart while the unit's own tick holds its lock;
//! 2. no update restart of a healthy current while it reports a tick or `restart_ok 0`;
//! 4. a binary runs (formats, preflight, self-test, restart) only after its digest was verified in
//!    the same round, and only if genuine;
//! 5. the version restarted onto is never failed or revoked;
//! 6. every state written parses;
//! 7. the updater is switched only to a steady current whose self-test passed.
//!
//! Checked between rounds: 8. a version that decides no boundary, or whose audit refuses its
//! close, is never steady: `ok` ticks alone pass no probation, through reboots that empty `/run`
//! too. 3. a failed or revoked running version is left within
//! `SWITCH_ATTEMPTS_MAX + TARGETS_MAX` rounds (plus the rounds a held lock or a crash costs) when
//! an eligible installed target exists, with or without a snapshot. And separately: a crash
//! between any two effects resumes to the same decision.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::missing_panics_doc
)]

mod common;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};

use common::{
    Behaviour, CONTROL, Crash, INSTALL, Mem, binary, config, kit, record, signed, simulate,
};
use sn46_hop::kit::Kit;
use sn46_types::release::ReleaseKind::{Release, Revoke};
use sn46_updater::SWITCH_ATTEMPTS_MAX;
use sn46_updater::release::{BINARIES, META_FILE};
use sn46_updater::state::{Phase, State, TARGETS_MAX};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

fn quiet_crashes() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if info.payload().downcast_ref::<Crash>().is_none() {
            default(info);
        }
    }));
}

/// One round that may crash; any other panic (a violated invariant) fails the test.
fn round_or_crash(m: &Mem, cfg: &sn46_updater::config::Config) -> bool {
    match catch_unwind(AssertUnwindSafe(|| m.try_round(cfg, false))) {
        Ok(r) => {
            r.unwrap();
            true
        }
        Err(payload) if payload.downcast_ref::<Crash>().is_some() => false,
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

/// Snapshot contents the model publishes.
struct Published {
    releases: Vec<u32>,
    revoked: Vec<u32>,
    outage: bool,
}

type Cache = std::collections::HashMap<(Vec<u32>, Vec<u32>), Vec<u8>>;

/// Serves the snapshot for `p`; during an outage (or by chance) an unreadable one.
fn publish(m: &Mem, k: &Kit, p: &Published, rng: &mut Rng, cache: &mut Cache) {
    if p.outage || rng.chance(15) {
        m.w().served.insert(CONTROL.into(), b"unreadable".to_vec());
        return;
    }
    // A replayed older snapshot sometimes leaves the revocations out.
    let revoked = if rng.chance(10) { Vec::new() } else { p.revoked.clone() };
    let bytes = cache.entry((p.releases.clone(), revoked.clone())).or_insert_with(|| {
        let mut records: Vec<_> =
            p.releases.iter().map(|v| signed(k, record(*v, Release, false))).collect();
        records.extend(revoked.iter().map(|v| signed(k, record(*v, Revoke, false))));
        common::snapshot_bytes(k, records)
    });
    m.serve_snapshot(bytes.clone());
}

fn genuine(m: &Mem, v: u32) -> bool {
    let w = m.0.borrow();
    let dir = PathBuf::from(INSTALL).join(v.to_string());
    w.files.contains_key(&dir.join(META_FILE))
        && BINARIES.iter().all(|n| w.files.get(&dir.join(n)) == Some(&binary(n, v)))
}

/// Whether the updater has a target it must reach: `previous` or the newest eligible installed
/// version, genuine, readable at the current data format, passing preflight.
fn target_exists(m: &Mem, s: &State) -> bool {
    let running = s.running();
    let eligible = |v: u32| v != 0 && v != running && !s.is_failed(v) && !s.is_revoked(v);
    let installed: Vec<u32> = (1..=9)
        .filter(|v| {
            m.0.borrow()
                .files
                .contains_key(&PathBuf::from(INSTALL).join(v.to_string()).join(META_FILE))
        })
        .collect();
    let newest = installed.iter().rev().copied().find(|v| eligible(*v));
    let w = m.0.borrow();
    let passes = |v: u32| {
        w.preflight.get(&v).copied().unwrap_or(0) == 0
            && w.formats.get(&v).copied().unwrap_or(1) >= s.formats
    };
    [Some(s.previous), newest]
        .into_iter()
        .flatten()
        .filter(|v| eligible(*v) && installed.contains(v))
        .any(|v| genuine(m, v) && passes(v))
}

fn setup(rng: &mut Rng) -> (Mem, sn46_updater::config::Config) {
    let m = Mem::new();
    let both = rng.chance(30);
    m.w().enabled = [true, both];
    for v in 2..=6 {
        let b = match rng.below(10) {
            0..=4 => Behaviour::Good,
            5 => Behaviour::ErrTicks,
            6 => Behaviour::Silent,
            7 => Behaviour::Overrun,
            8 => Behaviour::NeverDecides,
            _ => Behaviour::BoundaryErr,
        };
        m.w().behaviour.insert(v, b);
        let code = match rng.below(10) {
            0 => 78,
            1 => 1,
            _ => 0,
        };
        m.w().preflight.insert(v, code);
        m.w().formats.insert(v, if v >= 4 && rng.chance(30) { 2 } else { 1 });
        m.w().self_test_ok.insert(v, !rng.chance(10));
    }
    m.running(1, 0);
    let units: &[&str] = if both { &["sn46-signer", "sn46-watchdog"] } else { &["sn46-signer"] };
    (m, config(units))
}

/// Random world changes before a round.
fn disturb(m: &Mem, rng: &mut Rng, busy_run: &mut [u32; 2]) -> [bool; 2] {
    let mut busy = [false; 2];
    for (i, b) in busy.iter_mut().enumerate() {
        *b = busy_run[i] < 2 && rng.chance(30);
        busy_run[i] = if *b { busy_run[i] + 1 } else { 0 };
    }
    let mut w = m.w();
    w.restart_fails = rng.chance(8);
    w.fetch_fails = rng.chance(10);
    if rng.chance(2) {
        // A reboot: `/run` is emptied and systemd starts the units from the `current` link.
        drop(w);
        m.reboot();
        m.boot();
        w = m.w();
    }
    if rng.chance(3) {
        let v = 1 + rng.below(6) as u32;
        let path = PathBuf::from(INSTALL).join(v.to_string()).join("sn46-signer");
        if w.files.contains_key(&path) {
            w.files.insert(path, b"tampered".to_vec());
        }
    }
    busy
}

fn run_model(seed: u64, rounds: u32, cache: &mut Cache) -> (u32, u32) {
    let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let k = kit();
    let (m, cfg) = setup(&mut rng);
    let _ = &k;
    let mut published = Published { releases: vec![1], revoked: Vec::new(), outage: false };
    let (mut busy_run, mut bad_rounds, mut crashed_last) = ([0u32; 2], 0u32, false);
    let (mut crashes, mut rollbacks, mut outage_left) = (0, 0, 0u32);
    let bound = SWITCH_ATTEMPTS_MAX + TARGETS_MAX as u32 + 2 + 2 + 2;
    for _ in 0..rounds {
        if published.releases.len() < 6 && rng.chance(8) {
            published.releases.push(published.releases.len() as u32 + 1);
        }
        if rng.chance(4) {
            let v = published.releases[rng.below(published.releases.len() as u64) as usize];
            if !published.revoked.contains(&v) {
                published.revoked.push(v);
            }
        }
        // Long control outages: recovery must not wait for the snapshot.
        outage_left =
            if outage_left == 0 && rng.chance(5) { 25 } else { outage_left.saturating_sub(1) };
        published.outage = outage_left > 0;
        publish(&m, &k, &published, &mut rng, cache);
        let busy = disturb(&m, &mut rng, &mut busy_run);
        simulate(&m, 10_000 + rng.below(600_000), busy);
        let crash = !crashed_last && rng.chance(10);
        if crash {
            m.w().crash_in = Some(rng.below(12) as u32);
        }
        crashed_last = !round_or_crash(&m, &cfg);
        crashes += u32::from(crashed_last);
        m.w().crash_in = None;
        let s = m.state();
        let running = s.running();
        if let Phase::Steady { current } = s.phase {
            let behaves = m.0.borrow().behaviour.get(&current).copied();
            let unproven =
                matches!(behaves, Some(Behaviour::NeverDecides | Behaviour::BoundaryErr));
            assert!(!unproven, "seed {seed}: {current} ({behaves:?}) passed a probation: {s:?}");
        }
        let bad = running != 0 && (s.is_failed(running) || s.is_revoked(running));
        rollbacks += u32::from(
            matches!(s.phase, Phase::Judging(ref j) if j.kind == sn46_updater::state::Kind::Rollback),
        );
        if bad && target_exists(&m, &s) {
            bad_rounds += 1;
            assert!(
                bad_rounds <= bound,
                "seed {seed}: {running} not left in {bound} rounds: {s:?}"
            );
        } else {
            bad_rounds = 0;
        }
    }
    (crashes, rollbacks)
}

#[test]
fn random_sequences_keep_every_invariant() {
    quiet_crashes();
    let (mut crashes, mut rollbacks) = (0, 0);
    let mut cache = Cache::new();
    let seeds: u64 = std::env::var("MODEL_SEEDS").ok().and_then(|s| s.parse().ok()).unwrap_or(300);
    for seed in 1..=seeds {
        let (c, r) = run_model(seed, 120, &mut cache);
        crashes += c;
        rollbacks += r;
    }
    // The model must have exercised what it claims to.
    assert!(crashes > seeds as u32 / 3, "crashes {crashes}");
    assert!(rollbacks > seeds as u32 / 3, "rollback rounds {rollbacks}");
}

/// The world as a scenario left it, and a copy to replay.
fn replay(world: &common::World) -> Mem {
    let m = Mem::new();
    *m.w() = world.clone();
    m
}

/// What a round decided: the state, the links, and which versions are installed.
type Decision = (State, Vec<(PathBuf, String)>, Vec<u32>);

fn decision(m: &Mem) -> Decision {
    let w = m.0.borrow();
    let links = w.links.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    drop(w);
    let installed = (1..=9).filter(|v| genuine(m, *v)).collect();
    (m.state(), links, installed)
}

fn decision_after_crash_at(
    world: &common::World,
    cfg: &sn46_updater::config::Config,
    at: u32,
) -> Decision {
    let m = replay(world);
    m.w().crash_in = Some(at);
    let crashed = !round_or_crash(&m, cfg);
    m.w().crash_in = None;
    if crashed {
        round_or_crash(&m, cfg);
    }
    decision(&m)
}

#[test]
fn a_crash_between_any_two_effects_resumes_to_the_same_decision() {
    quiet_crashes();
    let k = kit();
    let cfg = config(&["sn46-signer"]);
    type Scenario = (&'static str, &'static [u32], &'static [u32], u32, u32);
    let scenarios: [Scenario; 4] = [
        ("update with download", &[1, 2], &[], 1, 0),
        ("revocation rollback to previous", &[1, 2], &[2], 2, 1),
        ("revocation rollback with download", &[2, 3], &[2], 2, 0),
        ("self-update and prune", &[1, 2], &[], 2, 1),
    ];
    for (name, releases, revokes, running, previous) in scenarios {
        let m = Mem::new();
        m.running(running, previous);
        if name == "self-update and prune" {
            m.install(3);
            m.w().links.insert(Path::new(INSTALL).join("updater/current"), "../1".into());
        }
        let mut records: Vec<_> =
            releases.iter().map(|v| signed(&k, record(*v, Release, false))).collect();
        records.extend(revokes.iter().map(|v| signed(&k, record(*v, Revoke, false))));
        m.serve_snapshot(common::snapshot_bytes(&k, records));
        let world = m.0.borrow().clone();
        let clean = replay(&world);
        let before = decision(&clean);
        clean.round(&cfg, false);
        let expected = decision(&clean);
        assert_ne!(expected, before, "{name}: the round decides something");
        for at in 0..40 {
            let got = decision_after_crash_at(&world, &cfg, at);
            assert_eq!(got, expected, "{name}: crash before mutating call {at}");
        }
    }
}
