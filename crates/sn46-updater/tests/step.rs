//! `step` alone, one test per transition: facts in, the next state and effect out.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::missing_panics_doc
)]

mod common;

use common::{record, rev, verified, whole};
use sn46_types::ids::UnixSecs;
use sn46_types::release::ReleaseKind::{Release, Revoke};
use sn46_types::release::{Component, ReleaseParts, ReleaseRecord};
use sn46_updater::report::{Activity, Boundary, Decided, Outcome, Report, Sent};
use sn46_updater::state::{Judging, Kind, Passed, Phase, Stage, State, StuckWhy, Switch, Unit};
use sn46_updater::step::{Effect, Installed, Local, LockSeen, Note, Preflight, Probes, step};
use sn46_updater::{
    BOUNDARY_DEADLINE_MS, FAILING_MAX_MS, PROBATION_DEADLINE_MS, REPORT_SLACK_MS, SILENT_MS,
    START_DEADLINE_MS, STUCK_RETRY_MS, SWITCH_ATTEMPTS_MAX,
};

const NOW: u64 = 1_800_000_000_000;

fn report(v: u32, unit: Unit, at: u64) -> Report {
    Report {
        rev: rev(v),
        unit,
        activity: Activity::Wait,
        phase_since_ms: at,
        last: Some((Outcome::Ok, at)),
        restart_ok: true,
        overruns: 0,
        failing_since_ms: None,
        boundary: None,
    }
}

/// v`running` installed (with `installed`), current, reporting now; releases in the snapshot.
fn local(running: u32, installed: &[u32], releases: &[u32], revokes: &[u32]) -> Local {
    let mut l = Local::empty(NOW);
    l.units = vec![Unit::Signer];
    l.reports[0] = Some(report(running, Unit::Signer, NOW));
    let mut all: Vec<u32> = installed.iter().copied().chain([running]).collect();
    all.sort_unstable();
    all.dedup();
    l.installed = all.iter().map(|v| Installed { version: *v, rev: rev(*v) }).collect();
    l.current_link = Some(running);
    l.updater_link = Some(running);
    let mut records: Vec<_> = releases.iter().map(|v| record(*v, Release, false)).collect();
    records.extend(revokes.iter().map(|v| record(*v, Revoke, false)));
    l.snapshot = Some(verified(records));
    l
}

/// A state the updater made itself: it started `current` and knows its data format.
fn steady(current: u32, previous: u32) -> State {
    let mut s = State::first(current);
    s.previous = previous;
    s.formats = 1;
    s
}

/// Runs steps the way the driver would, every effect succeeding unless `fail` says otherwise,
/// until done. Returns the effects asked for and the final state.
fn drive(s: &State, l: &mut Local, fail: &dyn Fn(&Effect) -> bool) -> (Vec<Effect>, State) {
    let (mut s, mut p, mut effects) = (s.clone(), Probes::default(), Vec::new());
    for _ in 0..64 {
        let out = step(&s, l, &p);
        s = out.state;
        let e = out.effect;
        if e == Effect::Done {
            return (effects, s);
        }
        answer(&e, !fail(&e), l, &mut p);
        effects.push(e);
    }
    panic!("no end: {effects:?}");
}

fn answer(e: &Effect, ok: bool, l: &mut Local, p: &mut Probes) {
    match e {
        Effect::Download(r) => {
            p.downloaded.insert(r.version(), ok);
            if ok && !l.installed.iter().any(|i| i.version == r.version()) {
                l.installed.push(Installed { version: r.version(), rev: *r.git_rev() });
                l.installed.sort_by_key(|i| i.version);
            }
        }
        Effect::Verify(v) => {
            p.verified.insert(*v, ok);
        }
        Effect::Formats(v) => {
            p.formats.insert(*v, ok.then_some(1));
        }
        Effect::Preflight(v) => {
            p.preflight.insert(*v, if ok { Preflight::Ok } else { Preflight::Failed });
        }
        Effect::TryLock(u) => {
            p.lock[u.index()] = Some(if ok { LockSeen::Taken } else { LockSeen::Busy })
        }
        Effect::Link(v) => {
            p.linked.insert(*v, ok);
            if ok {
                l.current_link = Some(*v);
            }
        }
        Effect::Restart(u) => {
            p.restarted.insert((u.index(), l.current_link.unwrap()), ok);
            p.lock[u.index()] = None;
        }
        Effect::SelfTest(v) => {
            p.self_test.insert(*v, ok);
        }
        Effect::UpdaterFallback(v) => {
            p.fallback.insert(*v);
            if ok {
                l.updater_previous_link = *v;
            }
        }
        Effect::LinkUpdater(v) => {
            p.updater_linked = Some(ok);
            l.updater_link = Some(*v);
        }
        Effect::Prune(_) => p.pruned = true,
        Effect::Done => {}
    }
}

const fn never(_: &Effect) -> bool {
    false
}

fn judging_of(s: &State) -> Judging {
    match &s.phase {
        Phase::Judging(j) => j.clone(),
        p => panic!("not judging: {p:?}"),
    }
}

#[test]
fn steady_to_switching_to_judging_on_an_update() {
    let mut l = local(1, &[], &[1, 2], &[]);
    let (effects, s) = drive(&steady(1, 0), &mut l, &never);
    let kinds: Vec<String> = effects.iter().map(|e| format!("{e:?}")).collect();
    let order =
        ["Download", "Verify(2)", "Formats(2)", "Preflight(2)", "TryLock", "Link(2)", "Restart"];
    for (k, want) in kinds.iter().zip(order) {
        assert!(k.starts_with(want), "{kinds:?}");
    }
    let j = judging_of(&s);
    assert_eq!(
        (j.from, j.to, j.kind, j.stage, j.since_ms),
        (1, 2, Kind::Update, Stage::Start, NOW)
    );
}

#[test]
fn steady_stays_when_the_update_gate_is_closed() {
    type Case = (&'static str, fn(&mut Local));
    let cases: [Case; 5] = [
        ("busy", |l| l.reports[0].as_mut().unwrap().activity = Activity::Busy),
        ("restart_ok 0", |l| l.reports[0].as_mut().unwrap().restart_ok = false),
        ("stale", |l| l.now_ms += REPORT_SLACK_MS + 1),
        ("other rev", |l| l.reports[0].as_mut().unwrap().rev = rev(7)),
        ("no report", |l| l.reports[0] = None),
    ];
    for (name, change) in cases {
        let mut l = local(1, &[2], &[1, 2], &[]);
        change(&mut l);
        let (effects, s) = drive(&steady(1, 0), &mut l, &never);
        assert_eq!(s.phase, Phase::Steady { current: 1 }, "{name}");
        assert!(
            !effects.iter().any(|e| matches!(e, Effect::Restart(_) | Effect::Link(_))),
            "{name}"
        );
    }
    let mut l = local(1, &[2], &[1, 2], &[]);
    let (effects, s) = drive(&steady(1, 0), &mut l, &|e| matches!(e, Effect::TryLock(_)));
    assert_eq!(s.phase, Phase::Steady { current: 1 }, "lock busy");
    assert!(!effects.iter().any(|e| matches!(e, Effect::Restart(_))));
}

#[test]
fn steady_to_rolling_back_on_a_revocation_with_or_without_snapshot() {
    let mut l = local(2, &[1], &[1, 2], &[2]);
    let (_, s) = drive(&steady(2, 1), &mut l, &never);
    assert!(s.is_revoked(2));
    assert_eq!((judging_of(&s).to, judging_of(&s).kind), (1, Kind::Rollback));
    // The revocation remembered, no snapshot: still left.
    let mut l = local(2, &[1], &[], &[]);
    l.snapshot = None;
    let mut s = steady(2, 1);
    s.add_revoked(2);
    let (_, s) = drive(&s, &mut l, &never);
    assert_eq!(judging_of(&s).to, 1);
}

#[test]
fn switching_revoked_before_its_link_moved_goes_back_to_steady() {
    let w = Switch {
        from: 1,
        to: 2,
        kind: Kind::Update,
        attempts: 0,
        started_ms: NOW,
        asked_ms: 0,
        formats: 1,
        unit: Unit::Signer,
        passed: Passed::before(Unit::Signer),
    };
    let mut s = steady(1, 0);
    s.phase = Phase::Switching(w);
    let l = local(1, &[2], &[1, 2], &[2]);
    let out = step(&s, &l, &Probes::default());
    assert_eq!(out.state.phase, Phase::Steady { current: 1 });
    assert_eq!(out.effect, Effect::Prune(vec![2]), "steady again: the revoked one goes");
}

#[test]
fn switching_resumed_after_the_restart_goes_to_judging_without_restarting_again() {
    let w = Switch {
        from: 1,
        to: 2,
        kind: Kind::Update,
        attempts: 0,
        started_ms: NOW - 5,
        asked_ms: 0,
        formats: 1,
        unit: Unit::Signer,
        passed: Passed::before(Unit::Signer),
    };
    let mut s = steady(1, 0);
    s.phase = Phase::Switching(w);
    let mut l = local(2, &[1], &[1, 2], &[]);
    l.reports[0] = Some(report(2, Unit::Signer, NOW));
    let (effects, s) = drive(&s, &mut l, &never);
    assert_eq!(judging_of(&s).to, 2);
    assert_eq!(effects, [Effect::Verify(2), Effect::Formats(2)], "read, never restarted again");
}

/// A switch for an update, resumed (the round before it died, or its restart failed) or handed
/// on to the watchdog, restarts a unit only through the gate of any update.
#[test]
fn a_resumed_update_and_its_watchdog_handoff_wait_for_the_update_gate() {
    type Case = (&'static str, fn(&mut Report));
    let cases: [Case; 4] = [
        ("busy", |r| r.activity = Activity::Busy),
        ("restart_ok 0", |r| r.restart_ok = false),
        ("stale", |r| (r.phase_since_ms, r.last) = (1, None)),
        ("other rev", |r| r.rev = rev(7)),
    ];
    for unit in Unit::ALL {
        let w = Switch {
            from: 1,
            to: 2,
            kind: Kind::Update,
            attempts: 1,
            started_ms: NOW,
            asked_ms: 0,
            formats: 1,
            unit,
            passed: Passed::before(unit),
        };
        let mut s = steady(1, 0);
        s.phase = Phase::Switching(w);
        for (name, change) in cases {
            let mut l = local(1, &[2], &[1, 2], &[]);
            l.units = Unit::ALL.to_vec();
            let mut r = report(1, unit, NOW);
            change(&mut r);
            l.reports[unit.index()] = Some(r);
            let (effects, after) = drive(&s, &mut l, &never);
            assert!(!effects.iter().any(|e| matches!(e, Effect::Restart(_))), "{name} {unit:?}");
            assert_eq!(after.phase, s.phase, "{name} {unit:?}: it waits");
        }
        // No report at all from a unit that ran: it is not restarted blind either.
        let mut l = local(1, &[2], &[1, 2], &[]);
        l.units = Unit::ALL.to_vec();
        l.reports = [None, None];
        let (effects, _) = drive(&s, &mut l, &never);
        assert!(!effects.iter().any(|e| matches!(e, Effect::Restart(_))), "none {unit:?}");
        let mut l = local(1, &[2], &[1, 2], &[]);
        l.units = Unit::ALL.to_vec();
        l.reports[unit.index()] = Some(report(1, unit, NOW));
        let (effects, _) = drive(&s, &mut l, &never);
        assert!(effects.contains(&Effect::Restart(unit)), "{unit:?}: idle, it goes on");
    }
}

/// A watchdog that only ever fails says `restart_ok 0` for ever (a look that fails does not
/// know where the boundary is): that `0` must not keep the release that broke it.
#[test]
fn a_failing_watchdog_cannot_veto_its_own_rollback() {
    let unit = Unit::Watchdog;
    let w = Switch {
        from: 2,
        to: 1,
        kind: Kind::Rollback,
        attempts: 0,
        started_ms: NOW,
        asked_ms: 0,
        formats: 1,
        unit,
        passed: Passed::before(unit),
    };
    let mut s = steady(2, 1);
    s.add_failed(2);
    s.phase = Phase::Switching(w);
    let world = |last: Option<Outcome>| {
        let mut l = local(2, &[1], &[1, 2], &[]);
        l.units = Unit::ALL.to_vec();
        l.current_link = Some(1);
        let mut r = report(2, unit, NOW);
        (r.restart_ok, r.last) = (false, last.map(|o| (o, NOW)));
        l.reports[unit.index()] = Some(r);
        l
    };
    for failing in [Some(Outcome::Err), None] {
        let (effects, _) = drive(&s, &mut world(failing), &never);
        assert!(effects.contains(&Effect::Restart(unit)), "{failing:?}: {effects:?}");
    }
    // One whose last look went through is at a boundary when it says so: left alone.
    let (effects, _) = drive(&s, &mut world(Some(Outcome::Ok)), &never);
    assert!(!effects.iter().any(|e| matches!(e, Effect::Restart(_))), "{effects:?}");
}

/// A release that cannot start on this chain (a runtime it was not made for: exit 78 before any
/// report) leaves a failed unit with no report and no lock file. The release that can start
/// must still reach it; a unit somebody stopped is not touched.
#[test]
fn a_unit_that_failed_at_its_start_is_updated_without_a_report() {
    let mut l = local(1, &[], &[1, 2], &[]);
    l.reports[0] = None;
    let absent = |l: &mut Local, failed: bool| {
        l.failed[0] = failed;
        let (mut s, mut p, mut effects) = (steady(1, 0), Probes::default(), Vec::new());
        for _ in 0..32 {
            let o = step(&s, l, &p);
            s = o.state;
            match &o.effect {
                Effect::Done => break,
                Effect::TryLock(u) => p.lock[u.index()] = Some(LockSeen::Absent),
                e => answer(e, true, l, &mut p),
            }
            effects.push(o.effect);
        }
        (effects, s)
    };
    let (effects, s) = absent(&mut l.clone(), false);
    assert!(!effects.contains(&Effect::Restart(Unit::Signer)), "stopped, not failed: left");
    assert_eq!(s.phase, Phase::Steady { current: 1 });
    let (effects, s) = absent(&mut l, true);
    assert!(effects.contains(&Effect::Restart(Unit::Signer)), "{effects:?}");
    assert_eq!((judging_of(&s).from, judging_of(&s).to), (1, 2));
}

/// The floor of an install the updater did not make (the installer set `current`; the state
/// starts without a floor) is read from the running release before anything replaces it.
#[test]
fn an_adopted_install_gets_its_format_floor_before_anything_replaces_it() {
    let formats = |v: u32| if v == 1 { 1 } else { 2 };
    let adopt = |l: &mut Local, readable: bool| {
        let (mut s, mut p, mut effects) = (State::first(2), Probes::default(), Vec::new());
        for _ in 0..32 {
            let o = step(&s, l, &p);
            s = o.state;
            match &o.effect {
                Effect::Done => break,
                Effect::Formats(v) => drop(p.formats.insert(*v, readable.then_some(formats(*v)))),
                e => answer(e, true, l, &mut p),
            }
            effects.push(o.effect);
        }
        (effects, s)
    };
    // v2 runs (generation 2) and was revoked; v1 (generation 1) is the only other release.
    let mut l = local(2, &[1], &[1, 2], &[2]);
    let (effects, s) = adopt(&mut l, true);
    assert_eq!(effects[..2], [Effect::Verify(2), Effect::Formats(2)], "the floor first");
    assert_eq!(s.formats, 2);
    assert!(matches!(s.phase, Phase::Stuck { current: 2, .. }), "v1 would misread: {s:?}");
    assert!(!effects.iter().any(|e| matches!(e, Effect::Restart(_) | Effect::Link(_))));
    // A floor that cannot be read: nothing replaces the running release, newer or older.
    for (releases, revokes) in [(&[1u32, 2, 3][..], &[][..]), (&[1, 2][..], &[2][..])] {
        let mut l = local(2, &[1], releases, revokes);
        let (effects, s) = adopt(&mut l, false);
        assert_eq!(s.formats, 0);
        assert!(!effects.iter().any(|e| matches!(e, Effect::Restart(_) | Effect::Link(_))));
    }
}

/// Steps as the driver would, each version `v` writing format generation `v`, until done or
/// until `stop` names the effect the round dies before (its state is persisted, as the driver
/// does). `fail` names the effects that fail.
fn drive_formats(
    s: &State,
    l: &mut Local,
    fail: &dyn Fn(&Effect) -> bool,
    stop: &dyn Fn(&Effect) -> bool,
) -> (Vec<Effect>, State) {
    let (mut s, mut p, mut effects) = (s.clone(), Probes::default(), Vec::new());
    for _ in 0..64 {
        let o = step(&s, l, &p);
        s = o.state;
        if o.effect == Effect::Done || stop(&o.effect) {
            return (effects, s);
        }
        match &o.effect {
            Effect::Formats(v) => drop(p.formats.insert(*v, Some(*v))),
            e => answer(e, !fail(e), l, &mut p),
        }
        effects.push(o.effect);
    }
    panic!("no end: {effects:?}");
}

/// The floor rises when `current` names a release, not when a switch to it is planned: one
/// whose link never moved cannot have run, and the older reader stays a target.
#[test]
fn the_format_floor_rises_once_the_link_names_the_release() {
    let mut l = local(1, &[], &[1, 2], &[]);
    let link = |e: &Effect| matches!(e, Effect::Link(_));
    let (_, s) = drive_formats(&steady(1, 0), &mut l, &link, &never);
    assert_eq!(s.formats, 1, "the link never moved: {s:?}");
    let mut l = local(1, &[], &[1, 2], &[]);
    let (_, s) = drive_formats(&steady(1, 0), &mut l, &never, &never);
    assert_eq!((judging_of(&s).to, s.formats), (2, 2));
}

/// The round that linked v2 (which writes format 2) dies before the restart's result is
/// written, or the restart fails; systemd starts v2 all the same and it writes its format. The
/// next round sees v2 revoked: v1, which reads only format 1, is no rollback target any more.
#[test]
fn a_release_that_was_linked_raised_the_floor_whatever_became_of_its_restart() {
    for died in [true, false] {
        let mut l = local(1, &[], &[1, 2], &[]);
        let restart = |e: &Effect| matches!(e, Effect::Restart(_));
        let (fail, stop): (&dyn Fn(&Effect) -> bool, &dyn Fn(&Effect) -> bool) =
            if died { (&never, &restart) } else { (&restart, &never) };
        let (effects, s) = drive_formats(&steady(1, 0), &mut l, fail, stop);
        assert!(effects.contains(&Effect::Link(2)), "{effects:?}");
        assert!(matches!(s.phase, Phase::Switching(w) if w.to == 2 && w.formats == 2), "{s:?}");
        // v2 runs (nobody told the updater) and is revoked.
        l.reports[0] = Some(report(2, Unit::Signer, NOW));
        l.snapshot = Some(verified(vec![record(1, Release, false), record(2, Revoke, false)]));
        let (effects, s) = drive_formats(&s, &mut l, &never, &never);
        assert_eq!(s.formats, 2, "died {died}: {s:?}");
        assert!(!effects.contains(&Effect::Link(1)), "died {died}: never below the floor");
        assert!(matches!(s.phase, Phase::Stuck { why: StuckWhy::NoTarget, .. }), "{s:?}");
    }
}

fn switch(from: u32, to: u32, kind: Kind, unit: Unit) -> Switch {
    Switch {
        from,
        to,
        kind,
        attempts: 0,
        started_ms: NOW,
        asked_ms: 0,
        formats: 1,
        unit,
        passed: Passed::before(unit),
    }
}

/// A restart is written down before it is made. The round dies after it; v2 hangs in its start
/// (or exits before a report: an automatically restarted unit is never held as failed) and v1's
/// last report grows old. The gate of an update would wait on that report for ever: instead v2
/// has the start deadline, from the restart, to say something, and is then left.
#[test]
fn a_restart_that_left_no_result_and_no_report_is_given_up_at_the_start_deadline() {
    let restart = |e: &Effect| matches!(e, Effect::Restart(_));
    let mut l = local(1, &[2], &[1, 2], &[]);
    let (effects, s) = drive_formats(&steady(1, 0), &mut l, &never, &restart);
    assert!(effects.contains(&Effect::Link(2)));
    assert!(matches!(s.phase, Phase::Switching(w) if w.asked_ms == NOW), "before it is made");
    // The same with two releases of one data format, so that v1 can come back.
    let mut s = steady(1, 0);
    s.phase =
        Phase::Switching(Switch { asked_ms: NOW, ..switch(1, 2, Kind::Update, Unit::Signer) });
    l.current_link = Some(2);
    for report in [Some(report(1, Unit::Signer, NOW)), None] {
        // Before the deadline: it waits, and never restarts blind.
        l.reports[0] = report;
        l.now_ms = NOW + START_DEADLINE_MS;
        let (effects, waiting) = drive(&s, &mut l.clone(), &never);
        assert_eq!(waiting.phase, s.phase, "{effects:?}");
        assert!(!effects.iter().any(|e| matches!(e, Effect::Restart(_) | Effect::Link(_))));
        // Past it: v2 is failed and v1 comes back.
        l.now_ms = NOW + START_DEADLINE_MS + 1;
        let (effects, after) = drive(&s, &mut l.clone(), &never);
        assert!(after.failed.contains(&2), "{after:?}");
        assert!(effects.contains(&Effect::Link(1)), "{effects:?}");
        assert_eq!((judging_of(&after).to, judging_of(&after).kind), (1, Kind::Rollback));
    }
    // The old revision still speaks (the restart was never made): the switch goes on as before.
    l.reports[0] = Some(report(1, Unit::Signer, l.now_ms));
    let (effects, after) = drive(&s, &mut l, &never);
    assert!(effects.contains(&Effect::Restart(Unit::Signer)), "{effects:?}");
    assert_eq!(judging_of(&after).to, 2);
}

/// The link names v2 but no restart was ever asked (the host rebooted after the link moved, or
/// systemd restarted the unit on its own, the watchdog while it waited for its turn): v2 hangs
/// before its first report. The start deadline runs from when the silence is first seen, and v2
/// is then left; without it the switch waited on a report for ever.
#[test]
fn a_start_nobody_asked_for_that_never_reports_is_given_up_at_the_start_deadline() {
    for unit in [Unit::Signer, Unit::Watchdog] {
        let mut s = steady(1, 0);
        s.phase = Phase::Switching(switch(1, 2, Kind::Update, unit));
        let mut l = local(2, &[1], &[1, 2], &[]);
        l.units = vec![Unit::Signer, Unit::Watchdog];
        l.reports = [None, None];
        let (effects, waiting) = drive(&s, &mut l.clone(), &never);
        assert!(!effects.iter().any(|e| matches!(e, Effect::Restart(_))), "{effects:?}");
        assert!(matches!(waiting.phase, Phase::Switching(w) if w.asked_ms == NOW), "{waiting:?}");
        l.now_ms = NOW + START_DEADLINE_MS;
        assert_eq!(drive(&waiting, &mut l.clone(), &never).1.phase, waiting.phase, "{unit:?}");
        l.now_ms = NOW + START_DEADLINE_MS + 1;
        let (effects, after) = drive(&waiting, &mut l, &never);
        assert!(after.failed.contains(&2), "{unit:?}: {after:?}");
        assert!(effects.contains(&Effect::Link(1)), "{effects:?}");
    }
}

/// Codex pass 4: the signer passed on 2, and the watchdog, still on 1, is in a check longer than
/// the report's slack: its stale report starts the start deadline though nothing started 2. It
/// then reports again (a boundary near, `restart_ok 0`): the deadline is off, and a later slow
/// check past the first deadline does not fail 2, which never ran on the watchdog.
#[test]
fn the_revision_left_speaking_again_stops_the_start_deadline_its_silence_began() {
    let mut s = steady(1, 0);
    s.phase = Phase::Switching(switch(1, 2, Kind::Update, Unit::Watchdog));
    let mut l = local(2, &[1], &[1, 2], &[]);
    l.units = vec![Unit::Signer, Unit::Watchdog];
    l.reports = [Some(report(2, Unit::Signer, NOW)), Some(report(1, Unit::Watchdog, NOW - 60_000))];
    let (_, waiting) = drive(&s, &mut l.clone(), &never);
    assert!(matches!(waiting.phase, Phase::Switching(w) if w.asked_ms == NOW), "{waiting:?}");
    let mut near = report(1, Unit::Watchdog, NOW + 10_000);
    near.restart_ok = false;
    (l.now_ms, l.reports[1]) = (NOW + 10_000, Some(near));
    let (effects, spoke) = drive(&waiting, &mut l.clone(), &never);
    assert!(!effects.iter().any(|e| matches!(e, Effect::Restart(_))), "{effects:?}");
    assert!(matches!(spoke.phase, Phase::Switching(w) if w.asked_ms == 0), "{spoke:?}");
    l.now_ms = NOW + START_DEADLINE_MS + 1;
    let (effects, after) = drive(&spoke, &mut l, &never);
    assert!(!after.failed.contains(&2), "{after:?}");
    assert!(!effects.iter().any(|e| matches!(e, Effect::Link(_))), "{effects:?}");
    assert!(matches!(after.phase, Phase::Switching(w) if w.asked_ms == l.now_ms), "{after:?}");
}

/// Codex pass 5: the signer passed on 2, and the watchdog, still on 1, runs checks longer than the
/// report's slack, each read late by the updater: every report it reads is stale, yet each is newer
/// than the last. The revision left keeps speaking: 2, which never ran on the watchdog, is not
/// failed at the start deadline.
#[test]
fn a_revision_left_whose_every_report_is_read_stale_but_advancing_is_never_timed_out() {
    let mut s = steady(1, 0);
    s.phase = Phase::Switching(switch(1, 2, Kind::Update, Unit::Watchdog));
    let mut l = local(2, &[1], &[1, 2], &[]);
    l.units = vec![Unit::Signer, Unit::Watchdog];
    let rounds = START_DEADLINE_MS / 60_000 + 4;
    for k in 0..rounds {
        l.now_ms = NOW + k * 60_000;
        let mut checking = report(1, Unit::Watchdog, l.now_ms - 40_000);
        (checking.activity, checking.last) = (Activity::Busy, None);
        l.reports = [Some(report(2, Unit::Signer, l.now_ms)), Some(checking)];
        let (effects, after) = drive(&s, &mut l.clone(), &never);
        assert!(!after.failed.contains(&2), "round {k}: {after:?}");
        assert!(!effects.iter().any(|e| matches!(e, Effect::Link(_))), "{effects:?}");
        s = after;
    }
}

/// Codex pass 5: 2 was installed managing only the watchdog; the signer, unmanaged, still runs 1.
/// In 3's switch from 2 the operator manages the signer: its fresh report from 1 is the revision
/// it leaves, so it is restarted onto 3 like any unit, not taken as silent and 3 failed.
#[test]
fn a_unit_managed_anew_that_runs_an_older_release_is_switched_not_timed_out() {
    let mut s = steady(2, 1);
    s.phase = Phase::Switching(Switch {
        passed: Passed::NONE.with(Unit::Watchdog),
        ..switch(2, 3, Kind::Update, Unit::Signer)
    });
    let mut l = local(3, &[1, 2], &[1, 2, 3], &[]);
    l.units = vec![Unit::Signer, Unit::Watchdog];
    l.reports = [Some(report(1, Unit::Signer, NOW)), Some(report(3, Unit::Watchdog, NOW))];
    let (effects, after) = drive(&s, &mut l.clone(), &never);
    assert!(effects.contains(&Effect::Restart(Unit::Signer)), "{effects:?}");
    assert_eq!((judging_of(&after).unit, judging_of(&after).to), (Unit::Signer, 3));
    // A report from a revision known nowhere here is still no report from the one left.
    l.reports[0] = Some(Report { rev: rev(7), ..report(1, Unit::Signer, NOW) });
    let (effects, _) = drive(&s, &mut l, &never);
    assert!(!effects.contains(&Effect::Restart(Unit::Signer)), "{effects:?}");
}

/// The chain's runtime left the running release behind: its every tick fails, and its report
/// says a restart is welcome (nothing it holds can go out). The update is taken at once, not
/// held off by the failing ticks.
#[test]
fn a_unit_whose_ticks_fail_but_welcomes_a_restart_is_updated() {
    let mut l = local(1, &[2], &[1, 2], &[]);
    let r = l.reports[0].as_mut().unwrap();
    (r.last, r.failing_since_ms, r.restart_ok) =
        (Some((Outcome::Err, NOW)), Some(NOW - 900_000), true);
    let (effects, s) = drive(&steady(1, 0), &mut l, &never);
    assert!(effects.contains(&Effect::Restart(Unit::Signer)), "{effects:?}");
    assert_eq!(judging_of(&s).to, 2);
}

/// A switch resumed in a later round (its lock was busy, its restart failed, the watchdog's
/// turn came) checks the config and keys of now before it restarts anything.
#[test]
fn a_resumed_switch_runs_todays_preflight_before_its_restart() {
    let resumed = |linked: bool, preflight: Preflight| {
        let mut s = steady(1, 0);
        s.phase =
            Phase::Switching(Switch { attempts: 1, ..switch(1, 2, Kind::Update, Unit::Signer) });
        let mut l = local(1, &[2], &[1, 2], &[]);
        if linked {
            l.current_link = Some(2);
        }
        let (mut p, mut effects) = (Probes::default(), Vec::new());
        for _ in 0..64 {
            let o = step(&s, &l, &p);
            s = o.state;
            match &o.effect {
                Effect::Done => break,
                Effect::Preflight(2) => drop(p.preflight.insert(2, preflight)),
                e => answer(e, true, &mut l, &mut p),
            }
            effects.push(o.effect);
        }
        (effects, s)
    };
    let restarted = |effects: &[Effect]| effects.iter().any(|e| matches!(e, Effect::Restart(_)));
    let (effects, s) = resumed(false, Preflight::Ok);
    let at = |want: &Effect| effects.iter().position(|e| e == want).unwrap();
    assert!(at(&Effect::Preflight(2)) < at(&Effect::Restart(Unit::Signer)), "{effects:?}");
    assert_eq!(judging_of(&s).to, 2);
    // The config changed since the first try: v2 would exit at its start.
    let (effects, s) = resumed(false, Preflight::Blocked);
    assert!(!restarted(&effects) && !effects.contains(&Effect::Link(2)), "{effects:?}");
    assert_eq!(s.phase, Phase::Steady { current: 1 });
    assert!(s.blocked.iter().any(|b| b.version == 2), "retried when the config changes");
    let (effects, s) = resumed(false, Preflight::Failed);
    assert!(!restarted(&effects), "{effects:?}");
    assert_eq!((s.phase.clone(), s.failed.clone()), (Phase::Steady { current: 1 }, vec![2]));
    // Already linked (the restart before failed): v2 is left, not restarted into a config it
    // cannot run with.
    let (effects, s) = resumed(true, Preflight::Blocked);
    assert!(
        !effects.contains(&Effect::Restart(Unit::Signer)) || effects.contains(&Effect::Link(1))
    );
    assert_eq!((judging_of(&s).to, judging_of(&s).kind), (1, Kind::Rollback), "{effects:?}");
}

/// The operator disabled a unit (or took it out of the config) while a switch was waiting to
/// restart it: it is never restarted, and the switch goes on with what is managed now.
#[test]
fn a_switch_never_restarts_a_unit_that_is_no_longer_managed() {
    let restarts = |effects: &[Effect], unit: Unit| effects.contains(&Effect::Restart(unit));
    // The watchdog's turn, after the signer passed on v2; the watchdog was disabled.
    let mut s = steady(1, 0);
    s.phase = Phase::Switching(switch(1, 2, Kind::Update, Unit::Watchdog));
    let mut l = local(2, &[1], &[1, 2], &[]);
    l.reports[1] = Some(report(1, Unit::Watchdog, NOW));
    let (effects, after) = drive(&s, &mut l, &never);
    assert!(!restarts(&effects, Unit::Watchdog), "{effects:?}");
    assert_eq!((after.phase.clone(), after.previous), (Phase::Steady { current: 2 }, 1));
    // The signer's turn, the signer disabled, the watchdog managed: the watchdog takes it.
    s.phase = Phase::Switching(switch(1, 2, Kind::Update, Unit::Signer));
    let mut l = local(1, &[2], &[1, 2], &[]);
    l.units = vec![Unit::Watchdog];
    l.reports[1] = Some(report(1, Unit::Watchdog, NOW));
    let (effects, after) = drive(&s, &mut l, &never);
    assert!(!restarts(&effects, Unit::Signer), "{effects:?}");
    assert!(restarts(&effects, Unit::Watchdog), "{effects:?}");
    assert_eq!(judging_of(&after).unit, Unit::Watchdog);
    // Nothing managed any more and the link never moved: the update is given up.
    let mut l = local(1, &[2], &[1, 2], &[]);
    l.units = Vec::new();
    let out = step(&s, &l, &Probes::default());
    assert_eq!(out.state.phase, Phase::Steady { current: 1 });
    assert_eq!(out.effect, Effect::Done);
}

/// The signer passed on v2; the watchdog is judged and the operator disables and stops it: its
/// report goes with its runtime directory. Its silence fails nothing: v2 is settled. Judged on
/// the signer with the signer disabled, the watchdog takes its place; nothing managed, it waits.
#[test]
fn a_judged_unit_that_is_no_longer_managed_judges_nothing() {
    let mut s = judging_state(Stage::Probation);
    if let Phase::Judging(j) = &mut s.phase {
        (j.unit, j.passed) = (Unit::Watchdog, Passed::before(Unit::Watchdog));
    }
    let mut l = local(2, &[1], &[1, 2], &[]);
    l.now_ms = NOW + PROBATION_DEADLINE_MS + 1;
    let (effects, after) = drive(&s, &mut l.clone(), &never);
    assert!(!after.is_failed(2), "{after:?}");
    assert!(!effects.iter().any(|e| matches!(e, Effect::Link(_))), "{effects:?}");
    assert_eq!((after.phase, after.previous), (Phase::Steady { current: 2 }, 1));
    let s = judging_state(Stage::Start);
    l.units = vec![Unit::Watchdog];
    let out = step(&s, &l, &Probes::default());
    assert!(matches!(out.state.phase, Phase::Switching(w) if w.unit == Unit::Watchdog));
    l.units = Vec::new();
    let out = step(&s, &l, &Probes::default());
    assert_eq!((out.state.phase, out.effect), (s.phase, Effect::Done));
}

/// Codex pass 4: an update that began managing only the watchdog; during its probation the
/// operator manages the signer instead, which still runs 1. Neither passed on 2: the signer is
/// switched, not skipped for coming first in the order, and 2 is not steady yet. The same when
/// the change comes while the watchdog's switch waits.
#[test]
fn a_unit_managed_during_the_switch_is_switched_whatever_its_place_in_the_order() {
    let mut s = judging_state(Stage::Probation);
    if let Phase::Judging(j) = &mut s.phase {
        j.unit = Unit::Watchdog;
    }
    let mut l = local(2, &[1], &[1, 2], &[]);
    l.units = vec![Unit::Signer];
    let out = step(&s, &l, &Probes::default());
    let switching = |phase: &Phase| matches!(phase, Phase::Switching(w) if w.unit == Unit::Signer && w.passed == Passed::NONE);
    assert!(switching(&out.state.phase), "{:?}", out.state.phase);
    s.phase = Phase::Switching(switch(1, 2, Kind::Update, Unit::Watchdog));
    if let Phase::Switching(w) = &mut s.phase {
        w.passed = Passed::NONE;
    }
    let out = step(&s, &l, &Probes::default());
    assert!(switching(&out.state.phase), "{:?}", out.state.phase);
    // Passed on the signer: steady, the watchdog no longer managed.
    let mut s = judging_state(Stage::Probation);
    let mut l = local(2, &[1], &[1, 2], &[]);
    l.units = vec![Unit::Signer];
    if let Phase::Judging(j) = &mut s.phase {
        (j.unit, j.passed) = (Unit::Watchdog, Passed::NONE.with(Unit::Signer));
    }
    let out = step(&s, &l, &Probes::default());
    assert_eq!(out.state.phase, Phase::Steady { current: 2 });
}

/// Versions 2 and 3 were seen eligible; 3 is revoked. A snapshot from before both (only 1 in
/// it) played again must not bring 1 back in while 2 still stands.
#[test]
fn the_next_highest_version_seen_holds_when_the_highest_is_revoked() {
    let busy = |l: &mut Local| l.reports[0].as_mut().unwrap().activity = Activity::Busy;
    let mut s = steady(1, 0);
    for newest in [3, 4] {
        // Seen while the signer was busy: nothing switched.
        let mut l = local(1, &[], &[1, 2, 3, 4][..newest], &[]);
        busy(&mut l);
        s = drive(&s, &mut l, &never).1;
    }
    assert_eq!(s.seen, [1, 2, 3, 4]);
    s.add_revoked(4);
    let mut l = local(1, &[], &[1, 2], &[]);
    let (effects, out) = drive(&s, &mut l, &never);
    assert_eq!(out.phase, Phase::Steady { current: 1 }, "2 is below 3, which stands");
    assert!(!effects.iter().any(|e| matches!(e, Effect::Download(_) | Effect::Link(_))));
    // The snapshot of now, with 3 in it: taken.
    let mut l = local(1, &[], &[1, 2, 3], &[4]);
    let (_, out) = drive(&s, &mut l, &never);
    assert_eq!(judging_of(&out).to, 3);
    // And once 3 is revoked as well, nothing seen stands above 2 any more.
    s.add_revoked(3);
    let mut l = local(1, &[], &[1, 2], &[]);
    let (_, out) = drive(&s, &mut l, &never);
    assert_eq!(judging_of(&out).to, 2);
}

/// 3 and 4 first seen together, in one snapshot. Records are signed one by one, so a later
/// snapshot can revoke 4 and leave 3 out: 3 must still hold 2 back.
#[test]
fn every_eligible_release_of_a_snapshot_is_remembered_not_only_its_newest() {
    let mut l = local(1, &[], &[1, 3, 4], &[]);
    l.reports[0].as_mut().unwrap().activity = Activity::Busy;
    let s = drive(&steady(1, 0), &mut l, &never).1;
    assert_eq!(s.seen, [1, 3, 4]);
    let mut l = local(1, &[], &[1, 2], &[4]);
    let (effects, out) = drive(&s, &mut l, &never);
    assert_eq!(out.phase, Phase::Steady { current: 1 }, "2 is below 3, which stands");
    assert!(!effects.iter().any(|e| matches!(e, Effect::Download(_) | Effect::Link(_))));
}

/// A release the installer staged before control published it is installed but was never
/// published here: no rollback target until its record is due.
#[test]
fn a_staged_release_is_no_rollback_target_before_it_is_published() {
    let staged = |not_before: u32| {
        let r = record(3, Release, false);
        ReleaseRecord::new(ReleaseParts {
            kind: Release,
            component: Component::Validator,
            dev: false,
            version: 3,
            git_rev: *r.git_rev(),
            not_before: UnixSecs::new(not_before),
            artifact: *r.artifact(),
            compose: [0; 32],
            url: r.url().to_owned(),
        })
        .unwrap()
    };
    let later = u32::try_from(NOW / 1000).unwrap() + 3_600;
    let mut s = steady(2, 0);
    s.seen = vec![2];
    for (not_before, taken) in [(later, false), (0, true)] {
        let mut l = local(2, &[3], &[], &[2]);
        l.snapshot = Some(verified(vec![record(2, Revoke, false), staged(not_before)]));
        let (effects, out) = drive(&s, &mut l, &never);
        assert_eq!(effects.contains(&Effect::Link(3)), taken, "{effects:?}");
        if !taken {
            assert!(matches!(out.phase, Phase::Stuck { .. }), "{out:?}");
        }
    }
}

/// The fallback unit runs `updater/previous` as root: a new updater takes over only once the
/// one it replaces is linked there.
#[test]
fn the_updater_is_switched_only_once_the_one_it_replaces_is_the_fallback() {
    // The fallback names a revoked version: removed, and then the outgoing one is set, both in
    // this round.
    let mut l = local(2, &[1], &[1, 2], &[3]);
    (l.updater_link, l.updater_previous_link) = (Some(1), Some(3));
    let mut s = steady(2, 0);
    s.add_revoked(3);
    let (effects, _) = drive(&s, &mut l, &never);
    let at = |want: &Effect| effects.iter().position(|e| e == want);
    let (removed, set, linked) = (
        at(&Effect::UpdaterFallback(None)).unwrap(),
        at(&Effect::UpdaterFallback(Some(1))).expect("the outgoing updater becomes the fallback"),
        at(&Effect::LinkUpdater(2)).unwrap(),
    );
    assert!(removed < set && set < linked, "{effects:?}");
    assert_eq!((l.updater_link, l.updater_previous_link), (Some(2), Some(1)));
    // The fallback cannot be set: the updater stays, with an alarm, and is tried next round.
    let mut l = local(2, &[1], &[1, 2], &[]);
    l.updater_link = Some(1);
    let fallback = |e: &Effect| matches!(e, Effect::UpdaterFallback(_));
    let (effects, _) = drive(&steady(2, 0), &mut l, &fallback);
    assert!(!effects.contains(&Effect::LinkUpdater(2)), "{effects:?}");
    assert_eq!(effects.iter().filter(|e| fallback(e)).count(), 1, "asked once a round");
    assert_eq!((l.updater_link, l.updater_previous_link), (Some(1), None));
    let (effects, _) = drive(&steady(2, 0), &mut l, &never);
    assert!(effects.contains(&Effect::LinkUpdater(2)), "the next round: {effects:?}");
}

#[test]
fn a_revoked_updater_is_never_the_fallback() {
    // The updater that runs (v1) was revoked: v2's takes over and v1 is not kept as previous.
    let mut l = local(2, &[1], &[1, 2], &[1]);
    l.updater_link = Some(1);
    let (effects, _) = drive(&steady(2, 0), &mut l, &never);
    assert!(effects.contains(&Effect::LinkUpdater(2)), "{effects:?}");
    assert!(!effects.contains(&Effect::UpdaterFallback(Some(1))), "{effects:?}");
    assert_eq!(l.updater_previous_link, None);
    // A fallback link that names a version revoked since is removed, in any phase.
    let mut l = local(2, &[1], &[1, 2], &[1]);
    l.updater_previous_link = Some(1);
    let (effects, _) = drive(&steady(2, 0), &mut l, &never);
    assert_eq!(effects.first(), Some(&Effect::UpdaterFallback(None)));
    assert_eq!(l.updater_previous_link, None);
    let mut s = judging_state(Stage::Probation);
    s.add_revoked(3);
    let mut l = local(2, &[1], &[1, 2], &[]);
    l.updater_previous_link = Some(3);
    assert_eq!(step(&s, &l, &Probes::default()).effect, Effect::UpdaterFallback(None));
}

#[test]
fn switching_counts_failed_restarts_then_rolls_back() {
    let mut l = local(1, &[], &[1, 2], &[]);
    let restart_fails = |e: &Effect| matches!(e, Effect::Restart(_));
    let (_, s) = drive(&steady(1, 0), &mut l, &restart_fails);
    assert!(matches!(s.phase, Phase::Switching(w) if w.attempts == 1 && w.to == 2));
    let mut s2 = s.clone();
    for _ in 1..SWITCH_ATTEMPTS_MAX {
        let (_, next) = drive(&s2, &mut l, &restart_fails);
        s2 = next;
    }
    assert!(s2.is_failed(2));
    assert!(matches!(s2.phase, Phase::Switching(w) if w.to == 1 && w.kind == Kind::Rollback));
    let (_, s3) = drive(&s2, &mut l, &never);
    assert_eq!(judging_of(&s3).to, 1);
}

#[test]
fn switching_to_a_binary_that_no_longer_verifies_fails_it_without_a_restart() {
    let w = Switch {
        from: 1,
        to: 2,
        kind: Kind::Update,
        attempts: 0,
        started_ms: NOW,
        asked_ms: 0,
        formats: 1,
        unit: Unit::Signer,
        passed: Passed::before(Unit::Signer),
    };
    let mut s = steady(1, 0);
    s.phase = Phase::Switching(w);
    let mut l = local(1, &[2], &[1, 2], &[]);
    let (effects, s) = drive(&s, &mut l, &|e| matches!(e, Effect::Verify(2)));
    assert!(s.is_failed(2));
    assert_eq!(s.phase, Phase::Steady { current: 1 });
    assert!(!effects.iter().any(|e| matches!(e, Effect::Restart(_))));
}

fn judging_state(stage: Stage) -> State {
    let mut s = steady(1, 0);
    s.phase = Phase::Judging(Judging {
        from: 1,
        to: 2,
        kind: Kind::Update,
        unit: Unit::Signer,
        stage,
        since_ms: NOW,
        since_epoch: Some(10),
        last_end_ms: 0,
        overruns: 0,
        near_ms: None,
        passed: Passed::NONE,
    });
    s
}

#[test]
fn judging_start_to_probation_on_an_ok_tick_and_rollback_past_the_deadline() {
    let s = judging_state(Stage::Start);
    let mut l = local(2, &[1], &[1, 2], &[]);
    l.now_ms = NOW + 40_000;
    l.reports[0] = Some(report(2, Unit::Signer, NOW + 30_000));
    assert_eq!(judging_of(&step(&s, &l, &Probes::default()).state).stage, Stage::Probation);
    // The old revision's ok ticks never count.
    l.reports[0] = Some(report(1, Unit::Signer, NOW + 30_000));
    assert_eq!(judging_of(&step(&s, &l, &Probes::default()).state).stage, Stage::Start);
    l.now_ms = NOW + START_DEADLINE_MS + 1;
    let (_, s) = drive(&s, &mut l, &never);
    assert!(s.is_failed(2));
    assert_eq!(judging_of(&s).to, 1);
}

#[test]
fn judging_fails_on_ticks_that_keep_failing_never_on_a_blip() {
    // The judged revision (2) says since when its rounds fail; `at` is its newest tick end.
    let failing = |v: u32, since: u64, at: u64| {
        let mut r = report(v, Unit::Signer, at);
        (r.last, r.failing_since_ms) = (Some((Outcome::Err, at)), Some(since));
        r
    };
    let judged = |s: &State, r: Report| {
        let mut l = local(2, &[1], &[1, 2], &[]);
        (l.now_ms, l.reports[0]) = (r.latest_ms() + 1_000, Some(r));
        drive(s, &mut l, &never).1
    };
    for stage in [Stage::Start, Stage::Probation] {
        let s = judging_state(stage);
        // A node blip: two ticks failed, 4 s. Seen by the round or not, it fails nothing.
        let blip = judged(&s, failing(2, NOW + 10_000, NOW + 14_000));
        assert!(!blip.is_failed(2) && judging_of(&blip).to == 2, "{stage:?}");
        // An outage a reconnect or two ends, right up to the bound.
        let long = judged(&blip, failing(2, NOW + 10_000, NOW + 10_000 + FAILING_MAX_MS));
        assert!(!long.is_failed(2), "{stage:?}");
        // A good tick between two failures: the second starts from nothing.
        let good = judged(&long, report(2, Unit::Signer, NOW + 200_000));
        let again = judged(&good, failing(2, NOW + 300_000, NOW + 300_000 + FAILING_MAX_MS));
        assert!(!again.is_failed(2) && judging_of(&again).to == 2, "{stage:?}");
        // The other revision's failing is not the judged one's.
        let other = judged(&s, failing(1, NOW + 1_000, NOW + 2_000 + FAILING_MAX_MS));
        assert!(!other.is_failed(2) && judging_of(&other).to == 2, "{stage:?}");
        // Without a break past the bound: failed, however many rounds looked meanwhile.
        let dead = judged(&s, failing(2, NOW + 1_000, NOW + 1_001 + FAILING_MAX_MS));
        assert!(dead.is_failed(2), "{stage:?}");
        assert_eq!((judging_of(&dead).to, judging_of(&dead).kind), (1, Kind::Rollback));
    }
}

#[test]
fn judging_fails_on_two_overruns() {
    let s = judging_state(Stage::Start);
    let mut l = local(2, &[1], &[1, 2], &[]);
    // A tick past its bound ends the process (exit 75); the next one, which systemd starts five
    // seconds later, says in its report how many of its revision went that way. Nothing else
    // remembers: systemd's status of the exit is gone once the next process runs.
    let mut r = report(2, Unit::Signer, NOW + 10);
    (r.last, r.activity, r.overruns) = (None, Activity::Busy, 1);
    l.reports[0] = Some(r);
    let once = step(&s, &l, &Probes::default()).state;
    assert_eq!(judging_of(&once).overruns, 1);
    // The old revision's count is not the judged one's.
    let mut old = report(1, Unit::Signer, NOW + 20);
    old.overruns = 5;
    l.reports[0] = Some(old);
    assert_eq!(judging_of(&step(&once, &l, &Probes::default()).state).overruns, 1);
    r.overruns = 2;
    l.reports[0] = Some(r);
    let (_, twice) = drive(&once, &mut l, &never);
    assert!(twice.is_failed(2));
}

#[test]
fn probation_passes_on_a_newer_ok_boundary_and_fails_on_err_silence_or_none() {
    let s = judging_state(Stage::Probation);
    let mut l = local(2, &[1], &[1, 2], &[]);
    let mut r = report(2, Unit::Signer, NOW + 1_000);
    l.now_ms = NOW + 2_000;
    r.boundary = Some(whole(Unit::Signer, 10, Outcome::Ok));
    l.reports[0] = Some(r);
    assert!(matches!(step(&s, &l, &Probes::default()).state.phase, Phase::Judging(_)), "not newer");
    r.boundary = Some(whole(Unit::Signer, 11, Outcome::Ok));
    l.reports[0] = Some(r);
    let out = step(&s, &l, &Probes::default());
    assert_eq!(out.state.phase, Phase::Steady { current: 2 });
    assert_eq!(out.state.previous, 1);
    assert!(out.notes.contains(&Note::Installed { from: 1, to: 2 }));
    r.boundary = Some(whole(Unit::Signer, 11, Outcome::Err));
    l.reports[0] = Some(r);
    assert!(drive(&s, &mut l.clone(), &never).1.is_failed(2), "boundary err");
    let mut silent = l.clone();
    silent.reports[0] = Some(report(2, Unit::Signer, NOW));
    silent.now_ms = NOW + SILENT_MS + 1;
    assert!(drive(&s, &mut silent, &never).1.is_failed(2), "silent");
    let mut near = l.clone();
    r.boundary = None;
    r.restart_ok = false;
    near.reports[0] = Some(r);
    let noted = step(&s, &near, &Probes::default()).state;
    assert_eq!(judging_of(&noted).near_ms, Some(near.now_ms));
    near.now_ms += BOUNDARY_DEADLINE_MS + 1;
    let mut r2 = r;
    (r2.phase_since_ms, r2.last) = (near.now_ms, Some((Outcome::Ok, near.now_ms)));
    near.reports[0] = Some(r2);
    assert!(drive(&noted, &mut near, &never).1.is_failed(2), "no boundary result");
}

/// Codex review: a `restart_ok 0` early in the epoch (a failed tip read) that turns back to `1`
/// cancels the boundary deadline; a healthy release is not rolled back for it.
#[test]
fn a_passing_restart_ok_0_does_not_start_the_boundary_deadline() {
    let s = judging_state(Stage::Probation);
    let mut l = local(2, &[1], &[1, 2], &[]);
    let mut r = report(2, Unit::Signer, NOW + 1_000);
    l.now_ms = NOW + 2_000;
    r.restart_ok = false;
    l.reports[0] = Some(r);
    let noted = step(&s, &l, &Probes::default()).state;
    assert_eq!(judging_of(&noted).near_ms, Some(l.now_ms));
    l.now_ms += 60_000;
    (r.restart_ok, r.phase_since_ms, r.last) = (true, l.now_ms, Some((Outcome::Ok, l.now_ms)));
    l.reports[0] = Some(r);
    let cleared = step(&noted, &l, &Probes::default()).state;
    assert_eq!(judging_of(&cleared).near_ms, None);
    l.now_ms += BOUNDARY_DEADLINE_MS + 1;
    (r.phase_since_ms, r.last) = (l.now_ms, Some((Outcome::Ok, l.now_ms)));
    l.reports[0] = Some(r);
    assert!(matches!(step(&cleared, &l, &Probes::default()).state.phase, Phase::Judging(_)));
}

/// Codex plan review, finding 9: a release whose ticks are all `ok` and which never decides a
/// boundary (its close only ever waits, it never says a boundary is near) stayed in probation
/// for ever. It is rolled back at the absolute deadline, counted from the restart.
#[test]
fn a_release_that_never_reports_a_boundary_is_rolled_back_at_the_deadline() {
    let s = judging_state(Stage::Probation);
    let mut l = local(2, &[1], &[1, 2], &[]);
    let healthy_at = |l: &mut Local, now: u64| {
        l.now_ms = now;
        l.reports[0] = Some(report(2, Unit::Signer, now - 1_000));
    };
    let mut s = step(&s, &l, &Probes::default()).state;
    for hour in 1..=6 {
        healthy_at(&mut l, NOW + hour * 3_600_000);
        s = step(&s, &l, &Probes::default()).state;
        assert_eq!(judging_of(&s).to, 2, "hour {hour}: healthy ticks, still judged");
    }
    healthy_at(&mut l, NOW + PROBATION_DEADLINE_MS);
    assert_eq!(judging_of(&step(&s, &l, &Probes::default()).state).to, 2, "at the deadline");
    healthy_at(&mut l, NOW + PROBATION_DEADLINE_MS + 1);
    let out = step(&s, &l, &Probes::default());
    let why = "no boundary decided by the probation deadline";
    assert!(out.notes.contains(&Note::Refused { version: 2, why }), "{:?}", out.notes);
    let (_, after) = drive(&s, &mut l, &never);
    assert!(after.is_failed(2));
    assert_eq!((judging_of(&after).to, judging_of(&after).kind), (1, Kind::Rollback));
    // A chain with shorter epochs sets a shorter deadline; it is never longer than the built-in.
    let mut short = local(2, &[1], &[1, 2], &[]);
    short.probation_max_ms = 600_000;
    healthy_at(&mut short, NOW + 600_001);
    assert!(drive(&judging_state(Stage::Probation), &mut short, &never).1.is_failed(2));
    // It is absolute, from the restart: a release that has not ticked `ok` once by then is not
    // given the rest of the built-in start deadline on top.
    assert!(600_000 < START_DEADLINE_MS);
    let mut silent = local(2, &[1], &[1, 2], &[]);
    (silent.probation_max_ms, silent.reports[0]) = (600_000, None);
    silent.now_ms = NOW + 600_000;
    let start = judging_state(Stage::Start);
    assert_eq!(judging_of(&step(&start, &silent, &Probes::default()).state).to, 2, "at it");
    silent.now_ms = NOW + 600_001;
    assert!(drive(&start, &mut silent, &never).1.is_failed(2), "past it");
}

/// Finding 9: a tick that only waits is `ok`, and a wait is not a decision. Neither a close that
/// waits (no boundary named), nor a stored and audited close whose row is held by the rate limit,
/// nor one whose row the signer gave up as `unsent`, nor a boundary decided before the restart
/// passes a release; an `unsent` row fails none either.
#[test]
fn a_waiting_close_is_not_a_passed_probation() {
    let s = judging_state(Stage::Probation);
    let mut l = local(2, &[1], &[1, 2], &[]);
    l.now_ms = NOW + 2_000;
    let mut r = report(2, Unit::Signer, NOW + 1_000);
    let judged = |l: &Local| step(&s, l, &Probes::default()).state.phase;
    r.restart_ok = false;
    l.reports[0] = Some(r);
    assert!(matches!(judged(&l), Phase::Judging(_)), "ok ticks, the close waits: nothing named");
    let (ok, wait, sent) = (Some(Outcome::Ok), None::<Outcome>, Some(Sent::Ok));
    let named = |close, audit, send| {
        Some(Boundary { epoch: 11, decided: Decided::Signer { close, audit, send } })
    };
    r.boundary = named(ok, ok, None);
    l.reports[0] = Some(r);
    assert!(matches!(judged(&l), Phase::Judging(_)), "the row waits for the rate limit");
    r.boundary = named(ok, ok, Some(Sent::Unsent));
    l.reports[0] = Some(r);
    assert!(matches!(judged(&l), Phase::Judging(_)), "closed after its send window: unsent");
    r.boundary = named(wait, wait, Some(Sent::Unsent));
    l.reports[0] = Some(r);
    assert!(matches!(judged(&l), Phase::Judging(_)), "not planned again at a start");
    r.boundary = named(wait, ok, sent);
    l.reports[0] = Some(r);
    assert!(matches!(judged(&l), Phase::Judging(_)), "a row taken up at the start, not closed");
    r.boundary = named(ok, ok, sent);
    l.reports[0] = Some(r);
    assert_eq!(judged(&l), Phase::Steady { current: 2 }, "closed, audited and sent");
    // A refused audit fails the release at once, though its close stored and its burn row went,
    // and so it does when that row was not sent at all.
    r.boundary = named(ok, Some(Outcome::Err), Some(Sent::Unsent));
    l.reports[0] = Some(r);
    assert!(step(&s, &l, &Probes::default()).state.is_failed(2));
    r.boundary = named(ok, Some(Outcome::Err), sent);
    l.reports[0] = Some(r);
    let out = step(&s, &l, &Probes::default());
    let why = "the boundary's audit failed";
    assert!(out.notes.contains(&Note::Refused { version: 2, why }), "{:?}", out.notes);
    assert!(out.state.is_failed(2));
}

/// A report is the judged release's only when it names that release's revision: another
/// revision's `ok` ticks and its well decided boundary say nothing about this one.
#[test]
fn a_report_from_another_revision_does_not_judge_this_release() {
    let mut other = report(1, Unit::Signer, NOW + 1_000);
    other.boundary = Some(whole(Unit::Signer, 11, Outcome::Ok));
    let mut l = local(2, &[1], &[1, 2], &[]);
    l.now_ms = NOW + 2_000;
    l.reports[0] = Some(other);
    let start = step(&judging_state(Stage::Start), &l, &Probes::default()).state;
    assert_eq!(judging_of(&start).stage, Stage::Start, "its ok tick does not end the start check");
    let s = judging_state(Stage::Probation);
    let probation = step(&s, &l, &Probes::default()).state;
    assert_eq!(judging_of(&probation).to, 2, "its boundary does not pass the release");
    // The same line from the judged revision does.
    let mut ours = other;
    ours.rev = rev(2);
    l.reports[0] = Some(ours);
    assert_eq!(step(&s, &l, &Probes::default()).state.phase, Phase::Steady { current: 2 });
    // Only the other revision ever speaks: the judged one is silent, and is left.
    let mut l = local(2, &[1], &[1, 2], &[]);
    l.now_ms = NOW + SILENT_MS + 1;
    let mut late = other;
    (late.phase_since_ms, late.last) = (l.now_ms, Some((Outcome::Ok, l.now_ms)));
    l.reports[0] = Some(late);
    assert!(drive(&s, &mut l, &never).1.is_failed(2));
}

#[test]
fn a_passed_signer_hands_over_to_the_watchdog() {
    let s = judging_state(Stage::Probation);
    let mut l = local(2, &[1], &[1, 2], &[]);
    l.units = vec![Unit::Signer, Unit::Watchdog];
    let mut r = report(2, Unit::Signer, NOW);
    r.boundary = Some(whole(Unit::Signer, 11, Outcome::Ok));
    l.reports[0] = Some(r);
    let out = step(&s, &l, &Probes::default());
    assert!(
        matches!(out.state.phase, Phase::Switching(w) if w.unit == Unit::Watchdog && w.to == 2)
    );
    // The watchdog is not restarted while it says restart_ok 0, even for a rollback.
    let mut w_report = report(1, Unit::Watchdog, NOW);
    w_report.restart_ok = false;
    l.reports[1] = Some(w_report);
    let mut rb = out.state.clone();
    if let Phase::Switching(w) = &mut rb.phase {
        w.kind = Kind::Rollback;
    }
    let (effects, _) = drive(&rb, &mut l, &never);
    assert!(!effects.iter().any(|e| matches!(e, Effect::Restart(Unit::Watchdog))));
}

#[test]
fn rolling_back_drops_failing_targets_in_one_round_then_is_stuck() {
    let mut s = steady(3, 2);
    s.phase = Phase::RollingBack { bad: 3, targets: vec![2, 1] };
    s.add_failed(3);
    let mut l = local(3, &[1, 2], &[1, 2, 3], &[]);
    let (effects, out) = drive(&s, &mut l, &|e| matches!(e, Effect::Verify(2)));
    assert!(effects.contains(&Effect::Verify(1)));
    assert_eq!(judging_of(&out).to, 1);
    let (_, out) = drive(&s, &mut l, &|e| matches!(e, Effect::Verify(_) | Effect::Download(_)));
    assert!(matches!(out.phase, Phase::Stuck { current: 3, why: StuckWhy::NoTarget, .. }));
}

#[test]
fn stuck_alarms_every_round_and_looks_again_after_the_retry_time() {
    let mut s = steady(3, 0);
    s.add_failed(3);
    s.phase = Phase::Stuck { current: 3, why: StuckWhy::NoTarget, since_ms: NOW };
    let mut l = local(3, &[2], &[2, 3], &[]);
    let out = step(&s, &l, &Probes::default());
    assert_eq!(out.state.phase, s.phase);
    assert!(out.notes.contains(&Note::Stuck { version: 3 }));
    l.now_ms = NOW + STUCK_RETRY_MS;
    let (_, out) = drive(&s, &mut l, &never);
    assert_eq!(judging_of(&out).to, 2);
}

#[test]
fn nothing_below_the_highest_eligible_version_seen_is_an_update() {
    let mut s = steady(1, 0);
    s.add_seen(3);
    let mut l = local(1, &[], &[1, 2], &[]);
    let (effects, out) = drive(&s, &mut l, &never);
    assert_eq!(out.phase, Phase::Steady { current: 1 }, "a replayed snapshot without 3");
    assert!(!effects.iter().any(|e| matches!(e, Effect::Download(_))));
    s.add_revoked(3);
    let (_, out) = drive(&s, &mut l, &never);
    assert_eq!(judging_of(&out).to, 2, "3 revoked: 2 is the newest eligible");
}

#[test]
fn without_a_snapshot_no_update_and_no_download() {
    let mut l = local(1, &[], &[], &[]);
    l.snapshot = None;
    let (effects, out) = drive(&steady(1, 0), &mut l, &never);
    assert_eq!(out.phase, Phase::Steady { current: 1 });
    assert!(!effects.iter().any(|e| matches!(e, Effect::Download(_) | Effect::Restart(_))));
}

#[test]
fn a_first_install_needs_no_report_and_no_lock_file() {
    let mut l = local(1, &[], &[1], &[]);
    l.installed.clear();
    l.reports[0] = None;
    l.current_link = None;
    let (_, out) = drive(&State::first(0), &mut l, &|e| matches!(e, Effect::TryLock(_)));
    assert_eq!(out.phase, Phase::Steady { current: 0 }, "a busy lock still defers");
    let mut p = Probes::default();
    let mut s = State::first(0);
    for _ in 0..16 {
        let o = step(&s, &l, &p);
        s = o.state;
        match o.effect {
            Effect::TryLock(u) => p.lock[u.index()] = Some(LockSeen::Absent),
            Effect::Done => break,
            e => answer(&e, true, &mut l, &mut p),
        }
    }
    assert_eq!(judging_of(&s).to, 1);
}

#[test]
fn self_update_runs_after_steady_verify_and_self_test_then_prunes() {
    let mut l = local(2, &[1, 3], &[1, 2, 3], &[3]);
    l.updater_link = Some(1);
    let (effects, _) = drive(&steady(2, 1), &mut l, &never);
    // The updater it replaces becomes the fallback first.
    let want = [
        Effect::Verify(2),
        Effect::SelfTest(2),
        Effect::UpdaterFallback(Some(1)),
        Effect::LinkUpdater(2),
        Effect::Prune(vec![3]),
    ];
    assert_eq!(effects, want);
    assert_eq!((l.updater_link, l.updater_previous_link), (Some(2), Some(1)));
}
