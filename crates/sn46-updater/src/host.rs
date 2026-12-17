//! Every effect the updater has on the machine. [`SystemHost`] is the real one; the tests drive
//! whole rounds on an in-memory host.

use std::io::Read as _;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::state::Unit;

/// The most a child's stdout is read (`--formats` prints one number).
pub const STDOUT_BYTES_MAX: u64 = 4096;
/// How long a release's `--formats` or `--self-test` may run. Both read a file or two and
/// print a number: one that takes longer hangs, and is killed.
pub const PROBE_MAX: std::time::Duration = std::time::Duration::from_secs(60);
/// Seconds a preflight `--check` may run before systemd stops it.
pub const PREFLIGHT_SECS_MAX: u32 = 120;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct HostError(pub String);

impl HostError {
    fn at(path: &Path, e: &std::io::Error) -> Self {
        Self(format!("{}: {e}", path.display()))
    }
}

/// A non-blocking try at a unit's tick (or check) lock.
#[derive(Debug)]
pub enum Lock<G> {
    /// Ours while the guard lives: no tick starts.
    Taken(G),
    /// A tick holds it: leave and try next round. Never bypassed.
    Busy,
    /// No lock file: the unit has not run since boot.
    Absent,
}

pub trait Host {
    type Guard;
    fn now_ms(&self) -> u64;
    /// A file of at most `max` bytes; a larger one is an error.
    fn read(&self, path: &Path, max: u64) -> Result<Vec<u8>, HostError>;
    /// Writes beside `path` and renames over it.
    fn write_atomic(&self, path: &Path, bytes: &[u8]) -> Result<(), HostError>;
    fn mtime_secs(&self, path: &Path) -> Option<u64>;
    /// A symlink's target as written.
    fn read_link(&self, path: &Path) -> Option<String>;
    /// Points `link` at `target`: a new link beside it, renamed over it.
    fn symlink_atomic(&self, link: &Path, target: &str) -> Result<(), HostError>;
    fn list_dir(&self, dir: &Path, max: usize) -> Result<Vec<String>, HostError>;
    fn make_dir(&self, dir: &Path) -> Result<(), HostError>;
    fn rename(&self, from: &Path, to: &Path) -> Result<(), HostError>;
    /// A file or a whole directory; a missing path is not an error.
    fn remove_all(&self, path: &Path) -> Result<(), HostError>;
    fn sha256_file(&self, path: &Path, max: u64) -> Result<[u8; 32], HostError>;
    /// Runs the configured download command (`{url}` and `{out}` already replaced).
    fn fetch(&self, argv: &[String]) -> Result<(), HostError>;
    /// Unpacks a checked `.tar.gz` into `into`.
    fn unpack(&self, tarball: &Path, into: &Path) -> Result<(), HostError>;
    /// Runs a binary whose digest was verified; its exit status and stdout.
    fn run(&self, argv: &[String]) -> Result<(i32, Vec<u8>), HostError>;
    /// Runs a verified binary's `--check` as the service user, outside the updater's sandbox
    /// (`systemd-run`); its exit status.
    fn preflight(&self, argv: &[String]) -> Result<i32, HostError>;
    fn restart(&self, unit: Unit) -> Result<(), HostError>;
    fn is_enabled(&self, unit: Unit) -> bool;
    /// Whether systemd holds the unit as failed: its process exited and is not started again
    /// (the signer's exit 78 at a start it cannot make). Not a unit somebody stopped.
    fn is_failed(&self, unit: Unit) -> bool;
    fn try_lock(&self, path: &Path) -> Result<Lock<Self::Guard>, HostError>;
}

/// The machine.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemHost;

fn status_of(program: &str, cmd: &mut Command) -> Result<i32, HostError> {
    let status =
        cmd.stdin(Stdio::null()).status().map_err(|e| HostError(format!("{program}: {e}")))?;
    // A child killed by a signal has no code: never 0.
    Ok(status.code().unwrap_or(-1))
}

fn command(argv: &[String]) -> Result<(String, Command), HostError> {
    let (program, args) = argv.split_first().ok_or_else(|| HostError("an empty command".into()))?;
    let mut cmd = Command::new(program);
    cmd.args(args);
    Ok((program.clone(), cmd))
}

/// Runs `argv` for at most `limit`: its exit status and the first [`STDOUT_BYTES_MAX`] bytes it
/// printed. One still running then is killed and reaped, and so is one whose output is still
/// held open (by a child of its own) a moment after it exited: a release that hangs in a probe
/// costs a round its `limit`, never the timer's whole 30 minutes, and never holds a round run
/// by hand for ever.
pub fn run_within(
    argv: &[String],
    limit: std::time::Duration,
) -> Result<(i32, Vec<u8>), HostError> {
    let (program, mut cmd) = command(argv)?;
    let failed = |e: std::io::Error| HostError(format!("{program}: {e}"));
    let mut child = cmd.stdin(Stdio::null()).stdout(Stdio::piped()).spawn().map_err(failed)?;
    // Read beside the wait: a child that fills the pipe is not held up by us.
    let (sent, printed) = std::sync::mpsc::channel();
    if let Some(stdout) = child.stdout.take() {
        std::thread::spawn(move || {
            let mut out = Vec::new();
            let read = stdout.take(STDOUT_BYTES_MAX).read_to_end(&mut out);
            // The receiver may have given up on us: nothing to tell then.
            let _ = sent.send(read.map(|_| out));
        });
    }
    let deadline = std::time::Instant::now().checked_add(limit);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if deadline.is_some_and(|end| std::time::Instant::now() < end) => {
                std::thread::sleep(PROBE_POLL);
            }
            Ok(None) | Err(_) => {
                // Killed and reaped; a child already gone is fine.
                let _ = child.kill();
                let _ = child.wait();
                return Err(HostError(format!("{program} ran past {} s", limit.as_secs())));
            }
        }
    };
    match printed.recv_timeout(PROBE_OUTPUT_WAIT) {
        Ok(Ok(out)) => Ok((status.code().unwrap_or(-1), out)),
        Ok(Err(e)) => Err(failed(e)),
        Err(_) => Err(HostError(format!("{program}: its output stayed open after it exited"))),
    }
}

/// Between two looks at a running probe.
const PROBE_POLL: std::time::Duration = std::time::Duration::from_millis(20);
/// How long a probe's output is waited for once it exited.
const PROBE_OUTPUT_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

impl Host for SystemHost {
    type Guard = std::fs::File;

    fn now_ms(&self) -> u64 {
        let since =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
        u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
    }
    fn read(&self, path: &Path, max: u64) -> Result<Vec<u8>, HostError> {
        let file = std::fs::File::open(path).map_err(|e| HostError::at(path, &e))?;
        let mut out = Vec::new();
        file.take(max.saturating_add(1))
            .read_to_end(&mut out)
            .map_err(|e| HostError::at(path, &e))?;
        if u64::try_from(out.len()).unwrap_or(u64::MAX) > max {
            return Err(HostError(format!("{} is larger than {max} bytes", path.display())));
        }
        Ok(out)
    }
    fn write_atomic(&self, path: &Path, bytes: &[u8]) -> Result<(), HostError> {
        use std::io::Write as _;
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        let tmp = std::path::PathBuf::from(tmp);
        let mut f = std::fs::File::create(&tmp).map_err(|e| HostError::at(&tmp, &e))?;
        f.write_all(bytes).map_err(|e| HostError::at(&tmp, &e))?;
        f.sync_all().map_err(|e| HostError::at(&tmp, &e))?;
        std::fs::rename(&tmp, path).map_err(|e| HostError::at(path, &e))
    }
    fn mtime_secs(&self, path: &Path) -> Option<u64> {
        let m = std::fs::metadata(path).ok()?.modified().ok()?;
        Some(m.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs())
    }
    fn read_link(&self, path: &Path) -> Option<String> {
        std::fs::read_link(path).ok()?.into_os_string().into_string().ok()
    }
    fn symlink_atomic(&self, link: &Path, target: &str) -> Result<(), HostError> {
        let mut tmp = link.as_os_str().to_owned();
        tmp.push(".new");
        let tmp = std::path::PathBuf::from(tmp);
        let _ = std::fs::remove_file(&tmp); // A leftover from a crash; absent is fine.
        std::os::unix::fs::symlink(target, &tmp).map_err(|e| HostError::at(&tmp, &e))?;
        std::fs::rename(&tmp, link).map_err(|e| HostError::at(link, &e))
    }
    fn list_dir(&self, dir: &Path, max: usize) -> Result<Vec<String>, HostError> {
        let entries = std::fs::read_dir(dir).map_err(|e| HostError::at(dir, &e))?;
        Ok(entries
            .take(max)
            .filter_map(Result::ok)
            .filter_map(|e| e.file_name().into_string().ok())
            .collect())
    }
    fn make_dir(&self, dir: &Path) -> Result<(), HostError> {
        std::fs::create_dir_all(dir).map_err(|e| HostError::at(dir, &e))
    }
    fn rename(&self, from: &Path, to: &Path) -> Result<(), HostError> {
        std::fs::rename(from, to).map_err(|e| HostError::at(to, &e))
    }
    fn remove_all(&self, path: &Path) -> Result<(), HostError> {
        let done = match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => Err(e),
            Ok(m) if m.is_dir() => std::fs::remove_dir_all(path),
            Ok(_) => std::fs::remove_file(path),
        };
        done.map_err(|e| HostError::at(path, &e))
    }
    fn sha256_file(&self, path: &Path, max: u64) -> Result<[u8; 32], HostError> {
        let mut file = std::fs::File::open(path).map_err(|e| HostError::at(path, &e))?;
        let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
        let mut buf = vec![0u8; 1 << 16];
        let mut total: u64 = 0;
        loop {
            let n = file.read(&mut buf).map_err(|e| HostError::at(path, &e))?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
            if total > max {
                return Err(HostError(format!("{} is larger than {max} bytes", path.display())));
            }
            ctx.update(buf.get(..n).unwrap_or_default());
        }
        let digest = ctx.finish();
        <[u8; 32]>::try_from(digest.as_ref()).map_err(|_| HostError("sha256 length".into()))
    }
    fn fetch(&self, argv: &[String]) -> Result<(), HostError> {
        let (program, mut cmd) = command(argv)?;
        match status_of(&program, cmd.stdout(Stdio::null()))? {
            0 => Ok(()),
            code => Err(HostError(format!("{program} exited {code}"))),
        }
    }
    fn unpack(&self, tarball: &Path, into: &Path) -> Result<(), HostError> {
        let mut cmd = Command::new("tar");
        cmd.arg("-xzf").arg(tarball).arg("-C").arg(into).arg("--no-same-owner");
        match status_of("tar", &mut cmd)? {
            0 => Ok(()),
            code => Err(HostError(format!("tar exited {code}"))),
        }
    }
    fn run(&self, argv: &[String]) -> Result<(i32, Vec<u8>), HostError> {
        run_within(argv, PROBE_MAX)
    }
    fn preflight(&self, argv: &[String]) -> Result<i32, HostError> {
        let mut cmd = Command::new("systemd-run");
        cmd.args(["--wait", "--pipe", "--quiet", "--collect", "--uid=sn46"])
            .args(["--property=NoNewPrivileges=yes", "--property=ProtectSystem=strict"])
            .args(["--property=ProtectHome=yes", "--property=PrivateTmp=yes"])
            .arg(format!("--property=RuntimeMaxSec={PREFLIGHT_SECS_MAX}"))
            .arg("--")
            .args(argv)
            .stdout(Stdio::null());
        status_of("systemd-run", &mut cmd)
    }
    fn restart(&self, unit: Unit) -> Result<(), HostError> {
        let mut cmd = Command::new("systemctl");
        cmd.args(["restart", unit.name()]);
        match status_of("systemctl", &mut cmd)? {
            0 => Ok(()),
            code => Err(HostError(format!("systemctl restart {} exited {code}", unit.name()))),
        }
    }
    fn is_enabled(&self, unit: Unit) -> bool {
        let mut cmd = Command::new("systemctl");
        cmd.args(["is-enabled", "--quiet", unit.name()]);
        status_of("systemctl", &mut cmd).is_ok_and(|code| code == 0)
    }
    fn is_failed(&self, unit: Unit) -> bool {
        let mut cmd = Command::new("systemctl");
        cmd.args(["is-failed", "--quiet", unit.name()]);
        status_of("systemctl", &mut cmd).is_ok_and(|code| code == 0)
    }
    fn try_lock(&self, path: &Path) -> Result<Lock<Self::Guard>, HostError> {
        // Read-only: the lock is the signer's file in its runtime directory; flock needs only a
        // descriptor, and the updater's sandbox keeps /run read-only.
        let file = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Lock::Absent),
            Err(e) => return Err(HostError::at(path, &e)),
        };
        match file.try_lock() {
            Ok(()) => Ok(Lock::Taken(file)),
            Err(std::fs::TryLockError::WouldBlock) => Ok(Lock::Busy),
            Err(std::fs::TryLockError::Error(e)) => Err(HostError::at(path, &e)),
        }
    }
}
