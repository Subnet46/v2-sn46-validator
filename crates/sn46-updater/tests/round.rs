//! Whole rounds on the in-memory host. The first group ports the previous updater's round tests
//! that still apply (some with the opposite expectation, named for the Codex finding that
//! reversed them); the second covers the redesign's new rules.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::missing_panics_doc
)]

mod common;

use std::path::{Path, PathBuf};

use common::{
    CONTROL, EPOCH_MS, INSTALL, Mem, STATE, T0, binary, carrier, config, kit, record, rev, signed,
    simulate, snapshot_bytes,
};
use sn46_types::release::ReleaseKind::{Release, Revoke};
use sn46_updater::report::{Activity, Outcome, Report};
use sn46_updater::state::{Kind, Passed, Phase, Stage, State, Unit};
use sn46_updater::step::Note;

/// v`running` (with `previous`) on the signer; the snapshot carries `releases` and `revokes`.
fn host(running: u32, previous: u32, releases: &[u32], revokes: &[u32]) -> Mem {
    let m = Mem::new();
    m.running(running, previous);
    serve(&m, releases, revokes);
    m
}

fn serve(m: &Mem, releases: &[u32], revokes: &[u32]) {
    let k = kit();
    let mut records: Vec<_> =
        releases.iter().map(|v| signed(&k, record(*v, Release, false))).collect();
    records.extend(revokes.iter().map(|v| signed(&k, record(*v, Revoke, false))));
    m.serve_snapshot(snapshot_bytes(&k, records));
}

fn signer() -> sn46_updater::config::Config {
    config(&["sn46-signer"])
}

fn judging(m: &Mem) -> sn46_updater::state::Judging {
    match m.state().phase {
        Phase::Judging(j) => j,
        p => panic!("not judging: {p:?}"),
    }
}

/// From `Judging{start}` on `to` to steady: an ok tick, then an ok boundary in the next epoch.
fn pass_judging(m: &Mem) {
    simulate(m, 30_000, [false, false]);
    m.round(&signer(), false);
    assert_eq!(judging(m).stage, Stage::Probation);
    pass_judging_from_probation(m);
}

/// From probation to steady: a boundary of the next epoch decided `ok`.
fn pass_judging_from_probation(m: &Mem) {
    for _ in 0..6 {
        simulate(m, EPOCH_MS / 4, [false, false]);
        m.round(&signer(), false);
        if !matches!(m.state().phase, Phase::Judging(_)) {
            return;
        }
    }
    panic!("probation never ended: {:?}", m.state());
}

#[test]
fn a_newer_signed_release_is_installed_while_the_signer_is_idle() {
    let m = host(1, 0, &[1, 2], &[]);
    m.round(&signer(), false);
    let j = judging(&m);
    assert_eq!((j.from, j.to, j.kind, j.stage), (1, 2, Kind::Update, Stage::Start));
    assert_eq!(m.link("current").as_deref(), Some("2"));
    assert_eq!(m.restarts(Unit::Signer), 1);
    pass_judging(&m);
    assert_eq!(m.state().phase, Phase::Steady { current: 2 });
    assert_eq!(m.state().previous, 1);
}

#[test]
fn a_busy_signer_defers_the_switch() {
    let m = host(1, 0, &[1, 2], &[]);
    let mut r = m.report(Unit::Signer).unwrap();
    r.activity = Activity::Busy;
    m.write_report(&r);
    let out = m.round(&signer(), false);
    assert_eq!(m.state().phase, Phase::Steady { current: 1 });
    assert_eq!(m.restarts(Unit::Signer), 0);
    assert!(out.notes.iter().any(|n| matches!(n, Note::Deferred { to: 2, .. })));
}

#[test]
fn a_wrong_digest_an_unsigned_record_and_a_dev_record_are_refused() {
    let m = host(1, 0, &[1], &[]);
    let k = kit();
    let other = sn46_hop::crypto::SigningKey::from_seed(&[9; 32]).unwrap();
    let forged = record(3, Release, false);
    let forged = sn46_types::release::SignedRelease {
        signature: other.sign(&forged.to_bytes()),
        record: forged,
    };
    let records = vec![signed(&k, record(2, Release, true)), forged];
    m.serve_snapshot(snapshot_bytes(&k, records));
    m.round(&signer(), false);
    assert_eq!(m.state().phase, Phase::Steady { current: 1 }, "dev and forged never taken");
    // A wrong digest: the tarball served does not match SHA256SUMS.
    serve(&m, &[1, 4], &[]);
    m.w().served.insert(
        format!("{}{}.tar.gz", common::base_url(4), sn46_updater::release::bundle_name()),
        b"tampered".to_vec(),
    );
    let out = m.round(&signer(), false);
    assert_eq!(m.state().phase, Phase::Steady { current: 1 });
    assert!(out.notes.contains(&Note::Refused { version: 4, why: "download failed" }));
    assert!(!m.w().files.keys().any(|p| p.starts_with(Path::new(INSTALL).join("4"))));
}

#[test]
fn ticks_that_keep_failing_roll_back_and_a_good_report_ends_the_start_check() {
    let m = host(1, 0, &[1, 2], &[]);
    m.round(&signer(), false);
    m.w().behaviour.insert(2, common::Behaviour::ErrTicks);
    // Failing for a minute and a half is not yet the release's fault (a node away, a reconnect).
    for _ in 0..3 {
        simulate(&m, 30_000, [false, false]);
        m.round(&signer(), false);
        assert!(!m.state().is_failed(2) && judging(&m).to == 2);
    }
    simulate(&m, 60_000, [false, false]);
    m.round(&signer(), false);
    let s = m.state();
    assert!(s.is_failed(2));
    assert!(
        matches!(s.phase, Phase::Judging(ref j) if j.to == 1 && j.kind == Kind::Rollback),
        "{s:?}"
    );
    assert_eq!(m.link("current").as_deref(), Some("1"));
    // The good one passes its start check on its first ok tick.
    simulate(&m, 30_000, [false, false]);
    m.round(&signer(), false);
    assert_eq!(judging(&m).stage, Stage::Probation);
}

#[test]
fn a_revoked_release_is_left() {
    let m = host(2, 1, &[1, 2], &[2]);
    m.round(&signer(), false);
    let j = judging(&m);
    assert_eq!((j.from, j.to, j.kind), (2, 1, Kind::Rollback));
    assert!(m.state().is_revoked(2));
    assert_eq!(m.link("current").as_deref(), Some("1"));
    // Control goes away and the release before proves itself at a boundary: 2 stays left.
    m.w().served.remove(CONTROL);
    pass_judging(&m);
    assert_eq!(m.state().phase, Phase::Steady { current: 1 });
    // A snapshot from before the revocation does not bring it back.
    serve(&m, &[1, 2], &[]);
    simulate(&m, 30_000, [false, false]);
    m.round(&signer(), false);
    assert_eq!(m.state().phase, Phase::Steady { current: 1 }, "2 stays revoked");
    assert_eq!(m.link("current").as_deref(), Some("1"));
}

/// Issue 07 and plan review finding 10: a snapshot says its own `version`, and whoever can put
/// bytes in front of an updater can say the highest there is. An updater that remembered that
/// version before opening the snapshot's signature would refuse every later, genuine snapshot.
/// This updater believes nothing the carrier says about itself: it reads the records, each under
/// the root's own signature, and never the version.
#[test]
fn the_snapshot_signature_is_opened_before_its_version_is_believed() {
    let m = host(1, 0, &[1], &[]);
    let k = kit();
    // Nobody signed this carrier; it claims the highest version and brings a forged release 9.
    let other = sn46_hop::crypto::SigningKey::from_seed(&[9; 32]).unwrap();
    let forged = record(9, Release, false);
    let forged = sn46_types::release::SignedRelease {
        signature: other.sign(&forged.to_bytes()),
        record: forged,
    };
    let records = vec![signed(&k, record(1, Release, false)), forged];
    m.serve_snapshot(carrier(&k, u64::MAX, records, false));
    m.round(&signer(), false);
    assert_eq!(m.state().phase, Phase::Steady { current: 1 }, "nothing of it is taken");
    assert_eq!(m.state().seen, [1], "and nothing of it is remembered");
    // The genuine snapshot, at a version far below the forged one, with a valid release 2.
    serve(&m, &[1, 2], &[]);
    m.round(&signer(), false);
    assert_eq!(judging(&m).to, 2, "the forged high version blocked nothing");
    pass_judging(&m);
    assert_eq!(m.state().phase, Phase::Steady { current: 2 });
    // A record the root signed counts whatever carried it: a revocation arriving in a carrier
    // whose own signature does not open is obeyed.
    let records = [record(1, Release, false), record(2, Release, false), record(2, Revoke, false)];
    let records = records.into_iter().map(|r| signed(&k, r)).collect();
    m.serve_snapshot(carrier(&k, 3, records, false));
    simulate(&m, 30_000, [false, false]);
    m.round(&signer(), false);
    assert!(m.state().is_revoked(2));
    assert_eq!(judging(&m).to, 1);
}

/// The reports and the units' round locks live under `/run`, which a reboot empties. A release
/// in probation is not failed for the minutes its report is missing, and the freshly started
/// process, whose report starts empty, is judged at the next boundary it decides.
#[test]
fn a_reboot_with_run_cleared_recovers() {
    let m = host(1, 0, &[1, 2], &[]);
    m.round(&signer(), false);
    simulate(&m, 30_000, [false, false]);
    m.round(&signer(), false);
    assert_eq!(judging(&m).stage, Stage::Probation);
    let restarts = m.restarts(Unit::Signer);
    m.reboot();
    assert!(m.report(Unit::Signer).is_none());
    m.advance(120_000);
    m.round(&signer(), false);
    assert_eq!(judging(&m).to, 2, "no report and no lock: still judged, not failed");
    assert!(!m.state().is_failed(2));
    m.boot();
    m.advance(5_000);
    m.round(&signer(), false);
    assert_eq!(judging(&m).to, 2, "the first report after the boot says nothing yet");
    assert_eq!(m.restarts(Unit::Signer), restarts, "the updater restarted nothing meanwhile");
    pass_judging_from_probation(&m);
    assert_eq!(m.state().phase, Phase::Steady { current: 2 });
    // Steady through a reboot: nothing is switched while the units are down, and an update waits
    // for the first report of the running release.
    serve(&m, &[1, 2, 3], &[]);
    m.reboot();
    m.advance(120_000);
    let out = m.round(&signer(), false);
    assert_eq!(m.state().phase, Phase::Steady { current: 2 });
    assert!(out.notes.iter().any(|n| matches!(n, Note::Deferred { to: 3, .. })), "{out:?}");
    m.boot();
    simulate(&m, 30_000, [false, false]);
    m.round(&signer(), false);
    assert_eq!(judging(&m).to, 3);
}

/// A release that ticks `ok` and whose close only ever waits decides no boundary: it is rolled
/// back at the probation deadline, and one whose audit refuses its close at its first boundary.
#[test]
fn a_release_that_decides_no_boundary_or_fails_its_audit_is_rolled_back() {
    let m = host(1, 0, &[1, 2], &[]);
    m.w().behaviour.insert(2, common::Behaviour::NeverDecides);
    m.round(&signer(), false);
    let since = judging(&m).since_ms;
    let deadline = signer().probation_max_secs * 1_000;
    while m.w().now_ms <= since + deadline {
        assert!(!m.state().is_failed(2), "healthy ticks before the deadline: {:?}", m.state());
        simulate(&m, EPOCH_MS / 8, [false, false]);
        m.round(&signer(), false);
    }
    assert!(m.state().is_failed(2), "{:?}", m.state());
    assert_eq!(judging(&m).to, 1);
    pass_judging(&m);
    let m = host(1, 0, &[1, 2], &[]);
    m.w().behaviour.insert(2, common::Behaviour::BoundaryErr);
    m.round(&signer(), false);
    for _ in 0..12 {
        simulate(&m, EPOCH_MS / 8, [false, false]);
        m.round(&signer(), false);
    }
    assert!(m.state().is_failed(2), "{:?}", m.state());
    assert_eq!(m.state().phase, Phase::Steady { current: 1 });
}

#[test]
fn a_revoked_previous_is_never_the_rollback_target() {
    let m = host(3, 2, &[1, 2, 3], &[2, 3]);
    m.install(1);
    m.round(&signer(), false);
    assert_eq!(judging(&m).to, 1, "2 revoked, 1 the newest eligible installed");
}

#[test]
fn a_revocation_downloads_the_chosen_release_when_it_is_not_installed() {
    let m = host(2, 0, &[2, 3], &[2]);
    m.round(&signer(), false);
    assert_eq!(judging(&m).to, 3);
    assert!(m.w().log.iter().any(|l| l.contains("v3/SHA256SUMS")));
}

#[test]
fn every_failed_version_is_remembered() {
    let m = host(1, 0, &[1, 2], &[]);
    m.w().behaviour.insert(2, common::Behaviour::Silent);
    m.round(&signer(), false);
    m.advance(sn46_updater::START_DEADLINE_MS + 1);
    m.round(&signer(), false);
    assert!(m.state().is_failed(2), "{:?}", m.state());
    serve(&m, &[1, 2, 3], &[]);
    m.w().behaviour.insert(3, common::Behaviour::Silent);
    pass_judging(&m);
    simulate(&m, 30_000, [false, false]);
    m.round(&signer(), false);
    assert_eq!(judging(&m).to, 3, "2 is never tried again");
}

#[test]
fn a_stale_idle_report_defers_the_switch() {
    let m = host(1, 0, &[1, 2], &[]);
    m.advance(sn46_updater::REPORT_SLACK_MS + 1);
    let out = m.round(&signer(), false);
    assert_eq!(m.state().phase, Phase::Steady { current: 1 });
    assert!(out.notes.contains(&Note::Deferred { to: 2, why: "the report is stale" }));
}

#[test]
fn every_restart_runs_under_the_signers_tick_lock() {
    // The host records a violation for any restart while the tick holds the lock, and the lock
    // is taken before every restart: an update and a rollback.
    let m = host(1, 0, &[1, 2], &[]);
    m.round(&signer(), false);
    assert!(m.w().log.iter().any(|l| l.starts_with("restart sn46-signer onto 2")));
    serve(&m, &[1, 2], &[2]);
    m.round(&signer(), false);
    assert!(m.w().log.iter().any(|l| l.starts_with("restart sn46-signer onto 1")));
}

#[test]
fn a_failed_restart_is_retried_then_the_version_is_left() {
    let m = host(1, 0, &[1, 2], &[]);
    m.w().restart_fails = true;
    m.round(&signer(), false);
    assert!(matches!(m.state().phase, Phase::Switching(w) if w.attempts == 1), "{:?}", m.state());
    m.tick_units(Outcome::Ok);
    m.round(&signer(), false);
    assert!(m.state().is_failed(2), "SWITCH_ATTEMPTS_MAX failed restarts fail the version");
    assert!(
        matches!(m.state().phase, Phase::Switching(w) if w.to == 1 && w.kind == Kind::Rollback)
    );
    m.w().restart_fails = false;
    m.round(&signer(), false);
    assert_eq!(judging(&m).to, 1);
}

#[test]
fn a_stale_ok_report_does_not_make_a_version_healthy() {
    let m = host(1, 0, &[1, 2], &[]);
    m.round(&signer(), false);
    // A report from v2's revision whose tick ended before the switch.
    let since = judging(&m).since_ms;
    m.write_report(&Report {
        rev: rev(2),
        unit: Unit::Signer,
        activity: Activity::Wait,
        phase_since_ms: since - 5,
        last: Some((Outcome::Ok, since - 10)),
        restart_ok: true,
        overruns: 0,
        failing_since_ms: None,
        boundary: None,
    });
    m.advance(10_000);
    m.round(&signer(), false);
    assert_eq!(judging(&m).stage, Stage::Start);
}

#[test]
fn a_missing_signer_report_defers_an_established_install() {
    let m = host(1, 0, &[1, 2], &[]);
    m.w().files.remove(Path::new(sn46_updater::round::report_path(Unit::Signer)));
    let out = m.round(&signer(), false);
    assert_eq!(m.state().phase, Phase::Steady { current: 1 });
    assert!(out.notes.contains(&Note::Deferred { to: 2, why: "no report from the unit" }));
}

#[test]
fn a_failing_version_falls_back_to_an_older_eligible_one_when_previous_is_revoked() {
    let m = host(3, 2, &[1, 2, 3], &[2]);
    m.install(1);
    let mut s = m.state();
    s.phase = Phase::Steady { current: 3 };
    m.set_state(&s);
    serve(&m, &[1, 2, 3], &[2, 3]);
    m.round(&signer(), false);
    assert_eq!(judging(&m).to, 1);
}

#[test]
fn a_busy_report_never_defers_a_rollback_only_the_lock_does() {
    // Codex finding B (was `a_fresh_busy_report_defers_a_revocation_rollback`): a build failing
    // every tick with `busy err` reports deferred its own rollback forever.
    let m = host(2, 1, &[1, 2], &[2]);
    let mut r = m.report(Unit::Signer).unwrap();
    (r.activity, r.restart_ok, r.last) =
        (Activity::Wait, false, Some((Outcome::Err, r.phase_since_ms)));
    m.write_report(&r);
    m.round(&signer(), false);
    assert_eq!(judging(&m).to, 1, "restart_ok 0 and err do not hold a rollback");
    // Only the lock does: a tick holding it defers, and the next round goes ahead.
    let m = host(2, 1, &[1, 2], &[2]);
    m.w().units[0].busy = true;
    m.round(&signer(), false);
    assert!(matches!(m.state().phase, Phase::Switching(w) if w.to == 1));
    assert_eq!(m.restarts(Unit::Signer), 0);
    m.w().units[0].busy = false;
    m.round(&signer(), false);
    assert_eq!(judging(&m).to, 1);
}

#[test]
fn a_previous_version_that_failed_here_is_never_the_fallback() {
    let m = host(3, 2, &[2, 3], &[3]);
    let mut s = m.state();
    s.add_failed(2);
    m.set_state(&s);
    m.round(&signer(), false);
    assert!(matches!(m.state().phase, Phase::Stuck { current: 3, .. }), "{:?}", m.state());
    assert_eq!(m.restarts(Unit::Signer), 0);
}

#[test]
fn a_malformed_state_file_is_an_error_and_only_an_absent_one_is_a_first_install() {
    let m = host(1, 0, &[1], &[]);
    m.w().files.insert(PathBuf::from(STATE), b"1 0 0 0 - 0\n".to_vec());
    assert!(m.try_round(&signer(), false).is_err());
    m.w().files.remove(Path::new(STATE));
    m.round(&signer(), false);
    assert_eq!(m.state().phase, Phase::Steady { current: 1 }, "adopted from the current link");
}

/// The updater's first run finds `current -> 5` whose meta file is gone: it is adopted as 5,
/// not as a first install (which would take 4 from the snapshot with no gate, over data 5
/// wrote). It does not verify, so nothing replaces it. A link to no version, or to version 0
/// (Codex pass 4: the state's word for a first install, which takes any release ungated), is no
/// install.
#[test]
fn an_install_whose_meta_is_unreadable_is_adopted_and_never_replaced() {
    let m = host(5, 0, &[4], &[]);
    m.w().files.remove(Path::new(STATE));
    m.w().files.remove(&PathBuf::from(INSTALL).join("5").join(sn46_updater::release::META_FILE));
    let summary = m.round(&signer(), false);
    assert_eq!(m.state().phase, Phase::Steady { current: 5 });
    assert_eq!((m.link("current").as_deref(), m.restarts(Unit::Signer)), (Some("5"), 0));
    assert!(summary.notes.iter().any(|n| matches!(n, Note::Refused { version: 5, .. })));
    m.w().files.remove(Path::new(STATE));
    m.w().links.insert(PathBuf::from(INSTALL).join("current"), "/elsewhere".into());
    assert!(m.try_round(&signer(), false).is_err());
    m.w().links.insert(PathBuf::from(INSTALL).join("current"), "0".into());
    assert!(m.try_round(&signer(), false).is_err(), "version 0 is no install");
    assert!(m.w().files.get(Path::new(STATE)).is_none(), "and no state is written for it");
}

#[test]
fn a_revocation_is_remembered_when_an_older_snapshot_is_replayed() {
    let m = host(1, 0, &[1, 2], &[2]);
    m.round(&signer(), false);
    assert!(m.state().is_revoked(2));
    serve(&m, &[1, 2], &[]);
    m.round(&signer(), false);
    assert_eq!(m.state().phase, Phase::Steady { current: 1 }, "2 stays revoked");
}

#[test]
fn a_cached_binary_that_does_not_match_its_digest_is_downloaded_again() {
    let m = host(1, 0, &[1, 2], &[]);
    m.install(2);
    m.w().files.insert(PathBuf::from(INSTALL).join("2/sn46-signer"), b"tampered".to_vec());
    m.round(&signer(), false);
    assert_eq!(judging(&m).to, 2);
    let w = m.w();
    assert_eq!(w.files[&PathBuf::from(INSTALL).join("2/sn46-signer")], binary("sn46-signer", 2));
}

#[test]
fn a_corrupted_rollback_target_without_a_record_is_dropped() {
    let m = host(2, 1, &[2], &[2]);
    m.w().files.insert(PathBuf::from(INSTALL).join("1/sn46-audit"), b"tampered".to_vec());
    let out = m.round(&signer(), false);
    assert!(out.notes.contains(&Note::Refused { version: 1, why: "digest does not verify" }));
    assert!(matches!(m.state().phase, Phase::Stuck { current: 2, .. }));
}

#[test]
fn only_current_previous_and_the_updater_links_are_kept() {
    let m = host(3, 2, &[1, 2, 3], &[]);
    m.install(1);
    m.round(&signer(), false);
    let w = m.w();
    assert!(!w.files.keys().any(|p| p.starts_with(Path::new(INSTALL).join("1"))));
    assert!(w.files.keys().any(|p| p.starts_with(Path::new(INSTALL).join("2"))));
}

#[test]
fn a_stalled_tick_defers_an_update_and_a_rollback_alike() {
    // Codex finding C: no lock bypass exists. A tick that holds the lock is waited for.
    let m = host(1, 0, &[1, 2], &[]);
    m.w().units[0].busy = true;
    let out = m.round(&signer(), false);
    assert_eq!(m.state().phase, Phase::Steady { current: 1 });
    assert!(out.notes.iter().any(|n| matches!(n, Note::Deferred { to: 2, .. })));
    serve(&m, &[1, 2], &[1]);
    m.install(2);
    let mut s = m.state();
    s.previous = 2;
    m.set_state(&s);
    m.round(&signer(), false);
    assert!(matches!(m.state().phase, Phase::Switching(w) if w.to == 2));
    assert_eq!(m.restarts(Unit::Signer), 0);
}

#[test]
fn replacing_a_revoked_version_keeps_the_good_previous_one() {
    let m = host(2, 1, &[1, 2, 3], &[2]);
    m.round(&signer(), false);
    assert_eq!(judging(&m).to, 1);
    pass_judging(&m);
    assert_eq!(m.state().phase, Phase::Steady { current: 1 });
    // Then 3, newer, is an update from 1; 1 stays the previous once 3 is steady.
    simulate(&m, 1_000, [false, false]);
    m.round(&signer(), false);
    assert_eq!(judging(&m).to, 3);
    pass_judging(&m);
    assert_eq!(m.state().previous, 1, "{:?} {:?}", m.state(), m.w().log);
}

// The redesign's own rules and the remaining Codex findings.

#[test]
fn a_long_tick_is_not_judged_before_the_start_deadline() {
    // Codex finding C: health was judged at 60/120 s, cutting a legitimate 11-minute tick.
    let m = host(1, 0, &[1, 2], &[]);
    m.round(&signer(), false);
    m.advance(sn46_updater::TICK_MAX_MS);
    m.round(&signer(), false);
    assert_eq!(judging(&m).stage, Stage::Start, "still waiting for the first tick");
    simulate(&m, 1_000, [false, false]);
    m.round(&signer(), false);
    assert_eq!(judging(&m).stage, Stage::Probation);
}

#[test]
fn a_failed_download_falls_back() {
    // Codex finding D: the newer replacement for a revoked version comes first (it is the
    // newest), fails to download, and the installed previous is tried in the same round.
    let m = host(2, 1, &[1, 2, 3], &[2]);
    let mut s = m.state();
    s.previous = 0;
    m.set_state(&s);
    m.w().fetch_fails = true;
    m.w().served.insert(CONTROL.into(), Vec::new());
    serve(&m, &[1, 2, 3], &[2]);
    m.w().served.remove(&format!("{}SHA256SUMS", common::base_url(3)));
    m.w().fetch_fails = false;
    m.round(&signer(), false);
    assert_eq!(judging(&m).to, 1);
}

#[test]
fn an_unreadable_snapshot_does_not_stop_a_rollback() {
    // Codex finding E: the round was snapshot-first.
    let m = host(1, 0, &[1, 2], &[]);
    m.round(&signer(), false);
    m.w().served.insert(CONTROL.into(), b"garbage".to_vec());
    m.w().behaviour.insert(2, common::Behaviour::Overrun);
    simulate(&m, 30_000, [false, false]);
    m.round(&signer(), false);
    simulate(&m, 30_000, [false, false]);
    m.round(&signer(), false);
    assert!(m.state().is_failed(2), "two exit-75 overruns");
    assert_eq!(judging(&m).to, 1);
}

/// Control hangs: the snapshot's fetch takes the download command's whole five minutes. The
/// rollback this host owes still gets its preflight in that round; the round's budget is for
/// the local work.
#[test]
fn a_hanging_snapshot_fetch_does_not_take_the_rollbacks_time() {
    let m = host(2, 1, &[1, 2], &[2]);
    let mut s = m.state();
    s.add_revoked(2);
    m.set_state(&s);
    {
        let mut w = m.w();
        w.fetch_fails = true;
        w.fetch_hangs_ms = 300_000;
    }
    m.round(&signer(), false);
    assert_eq!((judging(&m).to, judging(&m).kind), (1, Kind::Rollback), "{:?}", m.w().log);
}

/// The preflight checks the auditor's file the signer will run its auditor with: the one its
/// own config names, wherever that is.
#[test]
fn the_auditors_preflight_reads_the_file_the_signers_config_names() {
    let m = host(1, 0, &[1, 2], &[]);
    let signer_toml = "validator_hotkey = \"5Fabc\"\naudit_config = \"/srv/sn46/audit.toml\"\n";
    m.w().files.insert("/etc/sn46/signer.toml".into(), signer_toml.as_bytes().to_vec());
    m.round(&signer(), false);
    let log = m.w().log.clone();
    let audits: Vec<&String> =
        log.iter().filter(|l| l.starts_with("preflight") && l.contains("sn46-audit")).collect();
    assert_eq!(audits.len(), 1, "{log:?}");
    assert!(audits[0].ends_with("/2/sn46-audit /srv/sn46/audit.toml --check"), "{audits:?}");
    assert_eq!(judging(&m).to, 2);
}

/// A release this chain's runtime was not made for exits 78 at its start, before any report,
/// and systemd holds its unit as failed. The release that can start is still taken.
#[test]
fn a_release_that_cannot_start_is_replaced_by_one_that_can() {
    let m = host(1, 0, &[1], &[]);
    {
        let mut w = m.w();
        w.units[0].running = None;
        w.units[0].failed = true;
        w.files.remove(std::path::Path::new(sn46_updater::round::report_path(Unit::Signer)));
    }
    m.round(&signer(), false);
    assert_eq!(m.restarts(Unit::Signer), 0, "nothing newer: it is left as it is");
    serve(&m, &[1, 2], &[]);
    m.round(&signer(), false);
    assert_eq!(m.restarts(Unit::Signer), 1, "{:?}", m.w().log);
    assert_eq!(judging(&m).to, 2);
    // And a release that fails that way under judgement is left like any that never reports.
    let m = host(1, 0, &[1, 2], &[]);
    m.w().behaviour.insert(2, common::Behaviour::CannotStart);
    m.round(&signer(), false);
    assert_eq!(judging(&m).to, 2);
    m.advance(sn46_updater::START_DEADLINE_MS + 1);
    m.round(&signer(), false);
    assert!(m.state().is_failed(2));
    assert_eq!((judging(&m).to, m.w().units[0].running), (1, Some(1)), "back on the old one");
}

#[test]
fn a_blocked_config_is_not_restarted_alarms_and_is_retried_when_the_config_changes() {
    let m = host(1, 0, &[1, 2], &[]);
    m.w().preflight.insert(2, 78);
    let out = m.round(&signer(), false);
    assert_eq!(m.state().phase, Phase::Steady { current: 1 });
    assert!(out.notes.contains(&Note::Refused { version: 2, why: "blocked-config" }));
    m.tick_units(Outcome::Ok);
    let out = m.round(&signer(), false);
    assert!(out.notes.contains(&Note::Refused { version: 2, why: "blocked-config" }));
    assert!(!m.w().log.iter().any(|l| l.starts_with("restart")));
    m.w().preflight.insert(2, 0);
    m.w().mtimes.insert(PathBuf::from("/etc/sn46/signer.toml"), T0 / 1_000 + 60);
    m.round(&signer(), false);
    assert_eq!(judging(&m).to, 2);
}

/// Codex review: a key or permission fix the updater cannot see (the key files are hidden from
/// it) unblocks the release within the hour: the blocked `--check` is run again.
#[test]
fn a_blocked_release_is_checked_again_after_an_hour() {
    let m = host(1, 0, &[1, 2], &[]);
    m.w().preflight.insert(2, 78);
    let out = m.round(&signer(), false);
    assert!(out.notes.contains(&Note::Refused { version: 2, why: "blocked-config" }));
    m.w().preflight.insert(2, 0);
    m.advance(30 * 60_000);
    m.tick_units(Outcome::Ok);
    m.round(&signer(), false);
    assert_eq!(m.state().phase, Phase::Steady { current: 1 }, "within the hour it stays blocked");
    m.advance(31 * 60_000);
    m.tick_units(Outcome::Ok);
    m.round(&signer(), false);
    assert_eq!(judging(&m).to, 2);
}

#[test]
fn an_older_format_reader_is_never_a_rollback_target() {
    let m = host(1, 0, &[1, 2], &[]);
    m.w().formats.insert(2, 2);
    m.round(&signer(), false);
    assert_eq!(m.state().formats, 2);
    serve(&m, &[1, 2], &[2]);
    let out = m.round(&signer(), false);
    assert!(out.notes.contains(&Note::Refused { version: 1, why: "reads an older data format" }));
    assert!(matches!(m.state().phase, Phase::Stuck { current: 2, .. }));
}

#[test]
fn the_updater_is_switched_only_after_steady_and_its_self_test() {
    let m = host(1, 0, &[1, 2], &[]);
    m.round(&signer(), false);
    assert_eq!(m.link("updater/current").as_deref(), Some("../1"));
    pass_judging(&m);
    assert_eq!(m.state().phase, Phase::Steady { current: 2 });
    m.w().self_test_ok.insert(2, false);
    simulate(&m, 1_000, [false, false]);
    let out = m.round(&signer(), false);
    assert!(out.notes.contains(&Note::Refused { version: 2, why: "self-test" }));
    assert_eq!(m.link("updater/current").as_deref(), Some("../1"));
    m.w().self_test_ok.insert(2, true);
    m.round(&signer(), false);
    assert_eq!(m.link("updater/current").as_deref(), Some("../2"));
    assert_eq!(m.link("updater/previous").as_deref(), Some("../1"));
    // Revoked later, the updater kept as the fallback (the fallback unit runs it as root) goes.
    serve(&m, &[1, 2], &[1]);
    m.round(&signer(), false);
    assert_eq!(m.link("updater/previous"), None, "{:?}", m.w().log);
    serve(&m, &[1, 2], &[]);
    m.w().links.insert(format!("{}/updater/previous", common::INSTALL).into(), "../1".into());
    let mut s = m.state();
    s.revoked.clear();
    m.set_state(&s);
    // The fallback points it back, and the version left is not switched to again.
    assert!(sn46_updater::round::restore_updater(&m, &signer()).unwrap());
    assert_eq!(m.link("updater/current").as_deref(), Some("../1"));
    m.round(&signer(), false);
    assert_eq!(m.link("updater/current").as_deref(), Some("../1"));
}

/// The fallback link cannot be written: the updater that runs stays (there would be nothing
/// to fall back to), with an alarm, until it can.
#[test]
fn the_updater_stays_while_the_one_it_replaces_cannot_be_made_the_fallback() {
    let m = host(1, 0, &[1, 2], &[]);
    m.round(&signer(), false);
    pass_judging(&m);
    m.w().fallback_fails = true;
    simulate(&m, 1_000, [false, false]);
    let out = m.round(&signer(), false);
    let why = "the updater it replaces could not be made the fallback";
    assert!(out.notes.contains(&Note::Refused { version: 2, why }), "{:?}", out.notes);
    assert_eq!(m.link("updater/current").as_deref(), Some("../1"));
    m.w().fallback_fails = false;
    m.round(&signer(), false);
    assert_eq!(m.link("updater/current").as_deref(), Some("../2"));
    assert_eq!(m.link("updater/previous").as_deref(), Some("../1"));
}

/// The signer's config does not say where the auditor's file is (or says it in a way only the
/// signer's own check takes): no auditor was checked, so nothing is switched to.
#[test]
fn a_release_is_not_taken_while_the_auditors_file_is_not_named() {
    for toml in ["validator_hotkey = \"5Abc\"\n", "audit_config = \"\"\n", "audit_config = 7\n"] {
        let m = host(1, 0, &[1, 2], &[]);
        m.w().files.insert(PathBuf::from("/etc/sn46/signer.toml"), toml.as_bytes().to_vec());
        let out = m.round(&signer(), false);
        assert_eq!(m.state().phase, Phase::Steady { current: 1 }, "{toml}");
        assert_eq!(m.restarts(Unit::Signer), 0, "{toml}");
        assert!(m.state().blocked.iter().any(|b| b.version == 2), "{toml}: {:?}", out.notes);
        assert_eq!(m.link("current").as_deref(), Some("1"), "{toml}");
    }
}

/// A release's `--formats` or `--self-test` that hangs is killed at its limit; one that leaves
/// its output open behind it does not hold the round either.
#[test]
fn a_probe_that_hangs_is_killed_at_its_limit() {
    use sn46_updater::host::run_within;
    let argv = |s: &str| ["/bin/sh".to_owned(), "-c".to_owned(), s.to_owned()];
    let limit = std::time::Duration::from_millis(300);
    assert_eq!(run_within(&argv("echo 3; exit 4"), limit), Ok((4, b"3\n".to_vec())));
    let began = std::time::Instant::now();
    let hung = run_within(&argv("echo 3; exec sleep 20"), limit);
    assert!(hung.is_err_and(|e| e.0.contains("ran past")), "killed, not waited for");
    assert!(run_within(&argv("sleep 6 & echo 3"), limit).is_err(), "its output stayed open");
    assert!(began.elapsed() < std::time::Duration::from_secs(5), "{:?}", began.elapsed());
}

#[test]
fn the_watchdog_is_restarted_after_the_signer_passed_and_never_at_restart_ok_0() {
    let m = Mem::new();
    m.w().enabled = [true, true];
    m.running(1, 0);
    serve(&m, &[1, 2], &[]);
    let both = config(&["sn46-signer", "sn46-watchdog"]);
    m.round(&both, false);
    assert_eq!((m.restarts(Unit::Signer), m.restarts(Unit::Watchdog)), (1, 0));
    simulate(&m, 30_000, [false, false]);
    m.round(&both, false);
    simulate(&m, EPOCH_MS / 3, [false, false]);
    m.round(&both, false);
    assert!(matches!(m.state().phase, Phase::Switching(w) if w.unit == Unit::Watchdog));
    let mut r = m.report(Unit::Watchdog).unwrap();
    r.restart_ok = false;
    m.write_report(&r);
    m.round(&both, false);
    assert_eq!(m.restarts(Unit::Watchdog), 0);
    r.restart_ok = true;
    m.write_report(&r);
    m.round(&both, false);
    assert_eq!(m.restarts(Unit::Watchdog), 1);
    assert!(matches!(m.state().phase, Phase::Judging(ref j) if j.unit == Unit::Watchdog));
}

/// Units found by `systemctl is-enabled`. A rollback waits for the watchdog's turn; while the
/// round fetches the snapshot the operator disables and stops the watchdog. The round does not
/// restart it on the answer it had before the fetch.
#[test]
fn a_unit_disabled_during_the_round_is_not_restarted() {
    let m = Mem::new();
    m.w().enabled = [true, true];
    m.running(2, 1);
    serve(&m, &[1, 2], &[2]);
    let mut s = m.state();
    s.add_revoked(2);
    s.phase = Phase::Switching(sn46_updater::state::Switch {
        from: 2,
        to: 1,
        kind: Kind::Rollback,
        attempts: 0,
        started_ms: m.w().now_ms,
        asked_ms: 0,
        formats: 0,
        unit: Unit::Watchdog,
        passed: Passed::before(Unit::Watchdog),
    });
    m.set_state(&s);
    m.w().links.insert(PathBuf::from(INSTALL).join("current"), "1".into());
    m.w().disable_in_fetch = Some(Unit::Watchdog);
    let mut found = signer();
    found.units = None;
    m.round(&found, false);
    assert_eq!(m.restarts(Unit::Watchdog), 0, "{:?}", m.w().log);
    assert!(!m.w().enabled[1]);
}

#[test]
fn spread_and_not_before_hold_an_update_and_now_skips_only_them() {
    let m = host(1, 0, &[1, 2], &[]);
    let mut cfg = signer();
    cfg.spread_secs = 7200;
    let signer_toml = b"validator_hotkey = \"5Abc\"\naudit_config = \"/etc/sn46/audit.toml\"\n";
    m.w().files.insert(PathBuf::from("/etc/sn46/signer.toml"), signer_toml.to_vec());
    let offset = sn46_updater::config::spread_offset_secs(Some("5Abc"), 7200);
    let k = kit();
    let mut r2 = record(2, Release, false);
    let not_before =
        u32::try_from(m.w().now_ms / 1000).unwrap() - u32::try_from(offset).unwrap() + 60;
    r2 = sn46_types::release::ReleaseRecord::new(sn46_types::release::ReleaseParts {
        kind: Release,
        component: r2.component(),
        dev: false,
        version: 2,
        git_rev: *r2.git_rev(),
        not_before: sn46_types::ids::UnixSecs::new(not_before),
        artifact: *r2.artifact(),
        compose: [0; 32],
        url: r2.url().to_owned(),
    })
    .unwrap();
    m.serve_snapshot(snapshot_bytes(
        &k,
        vec![signed(&k, record(1, Release, false)), signed(&k, r2)],
    ));
    m.round(&cfg, false);
    assert_eq!(m.state().phase, Phase::Steady { current: 1 }, "spread not yet passed");
    m.round(&cfg, true);
    assert_eq!(judging(&m).to, 2, "--now skips the spread");
}

#[test]
fn a_state_written_by_format_1_reads_in_this_build() {
    // Every format this updater ever wrote must keep reading in every later build.
    let v1 = "sn46-updater-state 1\nphase judging 3 4 update sn46-signer probation 1000 7 1200 \
              1 -\nprevious 2\nfailed 1\nrevoked 5,6\nseen 4,6\nblocked 7@99\nformats 1\n";
    let s = State::parse(v1).unwrap();
    assert!(matches!(s.phase, Phase::Judging(ref j) if j.to == 4 && j.since_epoch == Some(7)));
    assert_eq!(s.to_text(), v1);
    // A unit judged with fewer passed than those before it in the order (Codex pass 4) says so.
    let moved =
        v1.replace("sn46-signer probation", "sn46-watchdog probation").replace("1 -\n", "1 - -\n");
    let s = State::parse(&moved).unwrap();
    assert!(matches!(s.phase, Phase::Judging(ref j) if j.passed == Passed::NONE));
    assert_eq!(s.to_text(), moved);
    assert!(State::parse("sn46-updater-state 2\n").is_err());
    assert!(State::parse("1 0 0 0 - 0\n").is_err());
}
