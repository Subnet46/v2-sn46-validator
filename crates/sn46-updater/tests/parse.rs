//! The text formats and the command line, and the real host's file, link, lock and tar effects.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing, clippy::missing_panics_doc)]

mod common;

use std::path::PathBuf;

use common::rev;
use sn46_types::release::ReleaseKind::{Release, Revoke};
use sn46_updater::config::{Args, Config, Mode, hotkey, spread_offset_secs};
use sn46_updater::host::{Host, Lock, SystemHost};
use sn46_updater::release::{Meta, bundle_name, sums_digest, trusted_records};
use sn46_updater::report::{Activity, Boundary, Decided, Outcome, Report, Sent};
use sn46_updater::state::{Blocked, State, Unit};

#[test]
fn a_report_parses_strictly() {
    let hex = sn46_hop::http::hex(&rev(3));
    let line = format!("v3 {hex} primary tick 100 ok 90 1 0 - 7 ok ok -\n");
    let r = Report::parse(&line).unwrap();
    let (ok, err) = (Some(Outcome::Ok), Some(Outcome::Err));
    let decided = Decided::Signer { close: ok, audit: ok, send: None };
    assert_eq!(
        (r.unit, r.activity, r.last, r.boundary),
        (
            Unit::Signer,
            Activity::Busy,
            Some((Outcome::Ok, 90)),
            Some(Boundary { epoch: 7, decided })
        )
    );
    assert_eq!(common::report_text(&r), line);
    let w = Report::parse(&format!("v3 {hex} watchdog check 5 none 0 0 0 - - -")).unwrap();
    assert_eq!(
        (w.unit, w.activity, w.last, w.restart_ok, w.boundary),
        (Unit::Watchdog, Activity::Busy, None, false, None)
    );
    let w = Report::parse(&format!("v3 {hex} watchdog wait 5 ok 5 1 0 - 40 err\n")).unwrap();
    let decided = Decided::Watchdog(Outcome::Err);
    assert_eq!(w.boundary, Some(Boundary { epoch: 40, decided }));
    assert_eq!(common::report_text(&w), format!("v3 {hex} watchdog wait 5 ok 5 1 0 - 40 err\n"));
    let empty = Report::parse(&format!("v3 {hex} primary wait 1 none 0 0 0 - - - - -\n")).unwrap();
    assert_eq!((empty.last, empty.boundary), (None, None));
    assert_eq!(
        common::report_text(&empty),
        format!("v3 {hex} primary wait 1 none 0 0 0 - - - - -\n")
    );
    let failing =
        Report::parse(&format!("v3 {hex} primary tick 90 err 60 0 0 20 - - - -")).unwrap();
    assert_eq!((failing.failing_since_ms, failing.failing_ms()), (Some(20), 70));
    assert_eq!(empty.failing_ms(), 0);
    // A process started while its predecessor's rounds were failing has ended none itself.
    let taken = Report::parse(&format!("v3 {hex} primary wait 90 none 0 0 1 20 - - - -")).unwrap();
    assert_eq!((taken.last, taken.failing_ms()), (None, 70));
    for bad in [
        format!("v3 {hex} primary check 1 ok 1 1 0 - - - - -"),
        format!("v3 {hex} primary wait 1 ok 1 2 0 - - - - -"),
        format!("v3 {hex} primary wait 1 ok 1 1 0 - 5 - - -"),
        format!("v3 {hex} primary wait 1 ok 1 1 0 - - ok - -"),
        format!("v3 {hex} primary wait 1 ok 1 1 0 - 5 ok yes -"),
        format!("v3 {hex} primary wait 1 ok 1 1 0 - 5 ok"),
        format!("v3 {hex} watchdog wait 1 ok 1 1 0 - 5 ok ok ok"),
        format!("v3 {hex} watchdog wait 1 ok 1 1 0 - 5 -"),
        format!("v3 {hex} primary wait -1 ok 1 1 0 - - - - -"),
        format!("v3 {hex} primary wait 1 ok 1 1 - - - - - -"),
        format!("v3 {hex} primary wait 1 ok 1 1 - - - - -"),
        format!("v3 {hex} primary wait 1 ok 1 1 99999999999 - - - - -"),
        // Since when its rounds fail: a time while the last one failed, none once one passed.
        format!("v3 {hex} primary wait 9 ok 9 1 0 5 - - - -"),
        format!("v3 {hex} primary wait 9 err 9 1 0 - - - - -"),
        format!("v3 {hex} primary wait 9 err 9 1 0 10 - - - -"),
        format!("v3 {hex} primary wait 9 err 9 1 0 x - - - -"),
        format!("v2 {hex} primary wait 1 ok 1 1 0 - - -"),
        format!("v3 {hex} primary wait 1 ok 1 1 0 - - - - - extra"),
        "v3 abc primary wait 1 ok 1 1 0 - - - - -".to_owned(),
    ] {
        assert!(Report::parse(&bad).is_err(), "{bad}");
    }
    // The boundary as a whole: failed by any part, passed only by all of them.
    let part = |close, audit, send| {
        Boundary { epoch: 7, decided: Decided::Signer { close, audit, send } }.verdict()
    };
    let (sent, unsent) = (Some(Sent::Ok), Some(Sent::Unsent));
    assert_eq!(part(ok, ok, sent), Some(Outcome::Ok));
    assert_eq!(part(ok, ok, None), None, "a send that waits is not decided");
    assert_eq!(part(ok, ok, unsent), None, "a row never sent passes nothing and fails nothing");
    assert_eq!(part(ok, err, unsent), Some(Outcome::Err));
    assert_eq!(part(None, None, None), None);
    assert_eq!(part(ok, err, sent), Some(Outcome::Err), "a refused audit, though the burn went");
    assert_eq!(part(err, None, None), Some(Outcome::Err));
    assert_eq!(part(ok, ok, Some(Sent::Err)), Some(Outcome::Err));
    // A send given up is decided, and only a send may be so.
    let line = format!("v3 {hex} primary wait 100 ok 90 1 0 - 7 ok ok unsent\n");
    let unsent_line = Report::parse(&line).unwrap();
    let decided = Decided::Signer { close: ok, audit: ok, send: unsent };
    assert_eq!(unsent_line.boundary, Some(Boundary { epoch: 7, decided }));
    assert_eq!(common::report_text(&unsent_line), line);
    let alone = Report::parse(&format!("v3 {hex} primary wait 1 ok 1 0 0 - 7 - - unsent")).unwrap();
    assert_eq!(alone.boundary.map(|b| b.verdict()), Some(None));
    for bad in ["unsent ok -", "ok unsent -"] {
        let line = format!("v3 {hex} primary wait 1 ok 1 1 0 - 5 {bad}");
        assert!(Report::parse(&line).is_err(), "{line}");
    }
}

#[test]
fn the_state_round_trips_and_refuses_broken_files() {
    let mut s = State::first(4);
    s.add_failed(3);
    s.add_revoked(9);
    s.add_revoked(2);
    s.add_blocked(Blocked { version: 5, config_mtime: 77 });
    assert_eq!(State::parse(&s.to_text()).unwrap(), s);
    let text = s.to_text();
    for bad in [
        text.replace("revoked 2,9", "revoked 9,2"),
        text.replace("previous 0", "previous -1"),
        text.replace("phase steady 4", "phase steady"),
        format!("{text}extra 1\n"),
        text.replace("formats 0\n", ""),
    ] {
        assert!(State::parse(&bad).is_err(), "{bad}");
    }
}

#[test]
fn the_config_defaults_and_rules() {
    let c = Config::parse("").unwrap();
    assert_eq!(c, Config::default());
    assert_eq!(c.install_dir, "/opt/sn46/validator");
    assert_eq!(c.units(), None);
    let c =
        Config::parse("units = [\"sn46-watchdog\", \"sn46-signer\"]\nspread_secs = 0\n").unwrap();
    assert_eq!(c.units(), Some(vec![Unit::Signer, Unit::Watchdog]), "the signer first");
    for bad in [
        "install_dir = \"relative\"",
        "units = [\"sn46-router\"]",
        "fetch_cmd = [\"curl\", \"{url}\"]",
        "spread_secs = 99999999",
        "unknown = 1",
        // The installer knows the updater owns an install by this one path.
        "state_file = \"/var/lib/sn46-updater/custom.state\"",
    ] {
        assert!(Config::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn the_probation_deadline_is_one_epoch_and_a_boundarys_result_and_only_ever_shortened() {
    use sn46_updater::{BOUNDARY_DEADLINE_MS, EPOCH_MAX_MS, PROBATION_DEADLINE_MS};
    assert_eq!(EPOCH_MAX_MS, 1_800 * 12_000, "tempo 1,800 at 12 s a block");
    assert_eq!(PROBATION_DEADLINE_MS, EPOCH_MAX_MS + BOUNDARY_DEADLINE_MS);
    assert_eq!(Config::default().probation_max_secs, 24_090);
    assert_eq!(Config::parse("probation_max_secs = 600").unwrap().probation_max_secs, 600);
    assert!(Config::parse("probation_max_secs = 24091").is_err(), "never longer");
    assert!(Config::parse("probation_max_secs = 59").is_err(), "a start still fits");
}

#[test]
fn the_command_line() {
    let a = |s: &[&str], dev: bool| {
        Args::parse(&s.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>(), dev)
    };
    let d = a(&[], false).unwrap();
    assert_eq!(d.snapshot_url(), "https://control.instantnetwork.ai/v1/snapshot");
    assert_eq!(sn46_hop::http::hex(&d.root), sn46_updater::DEFAULT_ROOT);
    assert!(a(&["--control", "http://localhost:8080"], false).is_err(), "release: https only");
    assert!(a(&["--control", "http://localhost:8080"], true).is_ok(), "dev: http too");
    assert!(a(&["--root", "zz"], false).is_err());
    assert_eq!(
        a(&["--self-test", "--state", "/s"], false).unwrap().mode,
        Mode::SelfTest { state: "/s".into() }
    );
    assert!(a(&["--self-test"], false).is_err());
    assert_eq!(a(&["--restore-updater"], false).unwrap().mode, Mode::RestoreUpdater);
    assert!(a(&["--now"], false).unwrap().now);
}

#[test]
fn the_hotkey_and_the_spread() {
    let text = "validator_hotkey = \"5GrwvaEF\"\nkey_file = \"/etc/sn46/signer.key\"\n";
    assert_eq!(hotkey(text).as_deref(), Some("5GrwvaEF"));
    assert_eq!(hotkey("other = 1\n"), None);
    let a = spread_offset_secs(Some("5GrwvaEF"), 7200);
    assert!(a < 7200);
    assert_eq!(a, spread_offset_secs(Some("5GrwvaEF"), 7200), "stable");
    assert_eq!(spread_offset_secs(None, 7200), 7199, "without a hotkey: last");
    assert_eq!(spread_offset_secs(Some("x"), 0), 0);
}

#[test]
fn sums_meta_and_trusted_records() {
    let d = [7u8; 32];
    let name = format!("{}.tar.gz", bundle_name());
    let hex = sn46_hop::http::hex(&d);
    assert_eq!(sums_digest(&format!("{hex}  {name}\n"), &name), Some(d));
    assert_eq!(sums_digest(&format!("{hex} *{name}\n"), &name), Some(d));
    assert_eq!(sums_digest(&format!("{hex}  {name}\n{hex}  {name}\n"), &name), None, "twice");
    assert_eq!(sums_digest(&format!("{hex}  other.tar.gz\n"), &name), None);
    let m = Meta { version: 3, rev: rev(3), digests: [[1; 32], [2; 32], [3; 32]] };
    assert_eq!(Meta::parse(&m.to_text()), Some(m));
    let k = common::kit();
    let bytes = common::snapshot_bytes(
        &k,
        vec![
            common::signed(&k, common::record(2, Release, false)),
            common::signed(&k, common::record(3, Release, true)),
            common::signed(&k, common::record(1, Revoke, false)),
        ],
    );
    let root = k.root_public();
    let got = trusted_records(&bytes, &root, false).unwrap();
    let versions: Vec<u32> = got.records().iter().map(|r| r.version()).collect();
    assert_eq!(versions, vec![1, 2], "no dev record");
    let other = trusted_records(&bytes, &[9; 32], false).unwrap();
    assert!(other.records().is_empty(), "another root");
    assert!(trusted_records(b"garbage", &root, false).is_none());
}

fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("sn46-updater-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn the_system_host_files_links_and_hashes() {
    let h = SystemHost;
    let dir = scratch("files");
    let f = dir.join("a");
    h.write_atomic(&f, b"hello").unwrap();
    assert_eq!(h.read(&f, 5).unwrap(), b"hello");
    assert!(h.read(&f, 4).is_err(), "over the limit");
    assert_eq!(h.sha256_file(&f, 5).unwrap(), sn46_hop::crypto::sha256(b"hello"));
    assert!(h.sha256_file(&f, 4).is_err());
    h.make_dir(&dir.join("7")).unwrap();
    h.symlink_atomic(&dir.join("current"), "7").unwrap();
    h.symlink_atomic(&dir.join("current"), "8").unwrap();
    assert_eq!(h.read_link(&dir.join("current")).as_deref(), Some("8"));
    assert_eq!(h.list_dir(&dir, 1).unwrap().len(), 1, "bounded");
    h.remove_all(&dir.join("7")).unwrap();
    h.remove_all(&dir.join("never")).unwrap();
}

#[test]
fn the_system_host_lock_is_non_blocking_and_never_bypassed() {
    let h = SystemHost;
    let dir = scratch("lock");
    let path = dir.join("tick.lock");
    assert!(matches!(h.try_lock(&path).unwrap(), Lock::Absent));
    std::fs::write(&path, b"").unwrap();
    // The signer's tick holds it (another open file description).
    let tick = std::fs::File::open(&path).unwrap();
    tick.lock().unwrap();
    assert!(matches!(h.try_lock(&path).unwrap(), Lock::Busy));
    drop(tick);
    let guard = (0..100)
        .find_map(|_| {
            std::thread::sleep(std::time::Duration::from_millis(5));
            match h.try_lock(&path).unwrap() {
                Lock::Taken(g) => Some(g),
                _ => None,
            }
        })
        .unwrap();
    let tick = std::fs::File::open(&path).unwrap();
    assert!(tick.try_lock().is_err(), "no tick starts while the updater holds it");
    drop(guard);
    // A child forked by a parallel test may hold a copy of the descriptor until its exec closes
    // it (O_CLOEXEC): give it a moment.
    let free = (0..100).any(|_| {
        std::thread::sleep(std::time::Duration::from_millis(5));
        tick.try_lock().is_ok()
    });
    assert!(free);
}

#[test]
fn the_system_host_unpacks_a_release_tarball() {
    let h = SystemHost;
    let dir = scratch("tar");
    let bundle = dir.join("src").join(bundle_name());
    std::fs::create_dir_all(&bundle).unwrap();
    std::fs::write(bundle.join("sn46-signer"), b"bin").unwrap();
    let tar = dir.join("r.tar.gz");
    let ok = std::process::Command::new("tar")
        .arg("-czf")
        .arg(&tar)
        .arg("-C")
        .arg(dir.join("src"))
        .arg(bundle_name())
        .status()
        .unwrap()
        .success();
    assert!(ok);
    std::fs::create_dir_all(dir.join("out")).unwrap();
    h.unpack(&tar, &dir.join("out")).unwrap();
    assert_eq!(
        std::fs::read(dir.join("out").join(bundle_name()).join("sn46-signer")).unwrap(),
        b"bin"
    );
    let (code, out) = h.run(&["sh".into(), "-c".into(), "echo 3; exit 4".into()]).unwrap();
    assert_eq!((code, out), (4, b"3\n".to_vec()));
}

#[test]
fn the_example_config_parses_commented_and_uncommented_to_the_defaults() {
    let example = include_str!("../../../deploy/updater.example.toml");
    assert_eq!(Config::parse(example).unwrap(), Config::default());
    let uncommented: String = example
        .lines()
        .map(|l| match l.strip_prefix("# ") {
            Some(rest) if rest.contains(" = ") || rest.starts_with(' ') => rest,
            _ => l,
        })
        .collect::<Vec<_>>()
        .join("\n");
    let c = Config::parse(&uncommented).unwrap();
    assert_eq!(c.units(), Some(vec![Unit::Signer, Unit::Watchdog]));
    assert_eq!(Config { units: None, ..c }, Config::default());
}

#[test]
fn the_fallback_restores_only_after_the_updater_itself_failed() {
    use sn46_updater::round::restore_for;
    assert!(restore_for(None), "run by hand");
    assert!(restore_for(Some("exit-code")));
    assert!(restore_for(Some("signal")));
    assert!(restore_for(Some("core-dump")));
    assert!(!restore_for(Some("timeout")), "a slow download says nothing against the binary");
    assert!(!restore_for(Some("success")));
}
