//! `sn46-updater [--config /etc/sn46/updater.toml] [--control URL] [--root HEX] [--now]`: one
//! round, run by `sn46-updater.timer` (ADR 0024). Also `--self-test --state FILE` (run by the
//! old updater on a new one before it is switched to) and `--restore-updater` (run by
//! `sn46-updater-fallback.service` from `updater/previous`).
//!
//! Exits 0 after any round that could read and write its state, whatever it decided; non-zero
//! only when the updater itself cannot work (its config, its state), which starts the fallback.

use std::io::Write as _;
use std::path::Path;
use std::process::ExitCode;

use sn46_log::Level;
use sn46_log::events::UpdateEvent;
use sn46_log::sink::Logger;
use sn46_types::ids::UnixMillis;
use sn46_updater::config::{Args, CONFIG_BYTES_MAX, Config, Mode};
use sn46_updater::host::{Host, SystemHost};
use sn46_updater::round::{RoundInput, restore_for, restore_updater, run_round, self_test};
use sn46_updater::step::Note;

const DEV: bool = cfg!(feature = "dev");

fn main() -> ExitCode {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let args = match Args::parse(&raw, DEV) {
        Ok(a) => a,
        Err(e) => return fail(&e.to_string(), 2),
    };
    let host = SystemHost;
    let config = match read_config(&host, &args.config) {
        Ok(c) => c,
        Err(e) => return fail(&e, 78),
    };
    match &args.mode {
        Mode::SelfTest { state } => match self_test(&host, Path::new(state)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => fail(&e.to_string(), 1),
        },
        Mode::RestoreUpdater if !restore_for(failed_round_result().as_deref()) => ExitCode::SUCCESS,
        // Runs once the round's unit failed (OnFailure=), so after it, never beside it.
        Mode::RestoreUpdater => match restore_updater(&host, &config) {
            Ok(_) => ExitCode::SUCCESS,
            Err(e) => fail(&e.to_string(), 1),
        },
        Mode::Round => match round_lock(&config) {
            Ok(_held) => round(&host, &config, &args),
            Err(e) => fail(&e, 1),
        },
    }
}

/// How the round that started the fallback ended: systemd 251+ passes it as
/// `MONITOR_SERVICE_RESULT`; older systemd (Ubuntu 22.04 has 249) does not, so inside a unit
/// (`INVOCATION_ID` is set) the round unit's `Result` is read. `None` only when run by hand.
fn failed_round_result() -> Option<String> {
    if let Ok(result) = std::env::var("MONITOR_SERVICE_RESULT") {
        return Some(result);
    }
    std::env::var_os("INVOCATION_ID")?;
    let out = std::process::Command::new("systemctl")
        .args(["show", "-p", "Result", "--value", "sn46-updater.service"])
        .output()
        .ok()?;
    // Unreadable: treated as a failure of the binary, the old rule.
    let text = String::from_utf8(out.stdout).ok().filter(|_| out.status.success());
    Some(text.map_or_else(|| "exit-code".to_owned(), |t| t.trim().to_owned()))
}

/// One round at a time on a host: the timer's and `--now` from a shell would otherwise both
/// load, step and write the state and share the download directories. Held (blocking: the
/// running round is bounded by the unit's `TimeoutStartSec`) until the returned file drops.
fn round_lock(config: &Config) -> Result<std::fs::File, String> {
    let path = format!("{}.lock", config.state_file);
    // A `--now` before the timer ever ran: systemd's StateDirectory= has not made it yet.
    if let Some(dir) = Path::new(&path).parent() {
        use std::os::unix::fs::DirBuilderExt as _;
        let made = std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir);
        made.map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(|e| format!("{path}: {e}"))?;
    file.lock().map_err(|e| format!("{path}: {e}"))?;
    Ok(file)
}

/// The config file; a missing one means every default.
fn read_config(host: &SystemHost, path: &str) -> Result<Config, String> {
    match host.read(Path::new(path), CONFIG_BYTES_MAX) {
        Ok(bytes) => {
            let text = String::from_utf8(bytes).map_err(|_| format!("{path}: not UTF-8"))?;
            Config::parse(&text).map_err(|e| e.to_string())
        }
        Err(_) if host.mtime_secs(Path::new(path)).is_none() => Ok(Config::default()),
        Err(e) => Err(e.to_string()),
    }
}

fn round(host: &SystemHost, config: &Config, args: &Args) -> ExitCode {
    let Ok((log, writer)) = Logger::start(std::io::stdout(), Level::Info, 64) else {
        return fail("the logger did not start", 1);
    };
    let input = RoundInput {
        config,
        root: args.root,
        dev: DEV,
        now_flag: args.now,
        snapshot_url: args.snapshot_url(),
    };
    let result = run_round(host, &input);
    let at = UnixMillis::new(host.now_ms());
    let c = "validator";
    for note in result.as_ref().map(|s| s.notes.as_slice()).unwrap_or_default() {
        match *note {
            Note::Installed { from, to } => {
                log.log(at, &UpdateEvent::UpdateInstalled { component: c, from, to });
            }
            Note::RolledBack { from, to } => {
                let why = "failed or revoked";
                log.log(at, &UpdateEvent::UpdateRolledBack { component: c, from, to, why });
            }
            Note::Refused { version, why } => {
                log.log(at, &UpdateEvent::UpdateRefused { component: c, version, why });
            }
            Note::Deferred { to, why } => {
                log.log(at, &UpdateEvent::UpdateDeferred { component: c, to, why });
            }
            Note::Stuck { version } => {
                let why = "stuck: no eligible rollback target";
                log.log(at, &UpdateEvent::UpdateRefused { component: c, version, why });
            }
        }
    }
    drop(log);
    let _ = writer.join(); // The log thread ends with the logger; nothing to do if it panicked.
    match result {
        Ok(_) => ExitCode::SUCCESS,
        Err(e) => fail(&e.to_string(), 1),
    }
}

fn fail(why: &str, code: u8) -> ExitCode {
    let _ = writeln!(std::io::stderr(), "sn46-updater: {why}"); // Nowhere else to report it.
    ExitCode::from(code)
}
