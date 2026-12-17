//! `/etc/sn46/updater.toml`: every field optional. The command line ([`Args`]) adds the control
//! URL and the root key, both built in by default.

use serde::Deserialize;

use crate::state::Unit;

pub const CONFIG_PATH: &str = "/etc/sn46/updater.toml";
/// The largest config file read (the updater's own and the signer's, for the hotkey).
pub const CONFIG_BYTES_MAX: u64 = 64 * 1024;
/// The longest a spread may be: a week.
pub const SPREAD_SECS_MAX: u64 = 7 * 24 * 3600;
/// The shortest probation deadline a config may set: a start and a tick still fit.
pub const PROBATION_SECS_MIN: u64 = 60;
/// Words in `fetch_cmd`.
pub const FETCH_WORDS_MAX: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// Version directories, the `current` link and `updater/{current,previous}` live here.
    pub install_dir: String,
    /// Not in the config file: the unit's sandbox, the installer (which stops once this file
    /// exists: the updater owns the install) and the operator guide all name the one path.
    #[serde(skip)]
    pub state_file: String,
    /// The units managed, by name; `None` means those enabled (asked of systemd each round).
    pub units: Option<Vec<String>>,
    /// Hosts spread a release over this many seconds after its `not_before`.
    pub spread_secs: u64,
    /// The download command; `{out}` and `{url}` are replaced. It bounds time and size itself.
    pub fetch_cmd: Vec<String>,
    /// Only the `validator_hotkey` string is read from it, for the spread. Never a key file.
    pub validator_hotkey_file: String,
    /// The absolute end of a probation, in seconds from the restart: at most the built-in
    /// [`crate::PROBATION_DEADLINE_MS`] (the default), shorter on a chain with shorter epochs.
    pub probation_max_secs: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            install_dir: "/opt/sn46/validator".into(),
            state_file: "/var/lib/sn46-updater/state".into(),
            units: None,
            spread_secs: 7200,
            fetch_cmd: [
                "curl",
                "-fsSL",
                "--proto",
                "=https",
                "--max-time",
                "300",
                "--max-filesize",
                "1073741824",
                "-o",
                "{out}",
                "{url}",
            ]
            .map(str::to_owned)
            .to_vec(),
            validator_hotkey_file: "/etc/sn46/signer.toml".into(),
            probation_max_secs: crate::PROBATION_DEADLINE_MS / 1_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("updater config: {0}")]
    Toml(String),
    #[error("updater config: {0}")]
    Rule(&'static str),
    #[error("{0}")]
    Args(String),
}

impl Config {
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let c: Self = toml::from_str(text).map_err(|e| ConfigError::Toml(e.message().into()))?;
        c.check()?;
        Ok(c)
    }

    fn check(&self) -> Result<(), ConfigError> {
        let absolute = |p: &str| p.starts_with('/');
        if !absolute(&self.install_dir) || !absolute(&self.state_file) {
            return Err(ConfigError::Rule("install_dir and state_file are absolute paths"));
        }
        if self.install_dir.len() < 2 || self.install_dir.ends_with('/') {
            return Err(ConfigError::Rule("install_dir is a directory below / without a final /"));
        }
        let words = self.fetch_cmd.len();
        if words == 0 || words > FETCH_WORDS_MAX {
            return Err(ConfigError::Rule("fetch_cmd names a program and its arguments"));
        }
        let has = |w: &str| self.fetch_cmd.iter().filter(|a| a.contains(w)).count() == 1;
        if !has("{out}") || !has("{url}") {
            return Err(ConfigError::Rule("fetch_cmd holds {out} and {url} once each"));
        }
        if self.spread_secs > SPREAD_SECS_MAX {
            return Err(ConfigError::Rule("spread_secs is at most a week"));
        }
        let longest = crate::PROBATION_DEADLINE_MS / 1_000;
        if self.probation_max_secs < PROBATION_SECS_MIN || self.probation_max_secs > longest {
            return Err(ConfigError::Rule(
                "probation_max_secs is at least a minute and at most the built-in deadline",
            ));
        }
        if let Some(units) = &self.units
            && units.iter().any(|u| Unit::from_name(u).is_none())
        {
            return Err(ConfigError::Rule("units are sn46-signer and sn46-watchdog"));
        }
        Ok(())
    }

    /// The managed units named in the config, in restart order; `None` when detected.
    pub fn units(&self) -> Option<Vec<Unit>> {
        let names = self.units.as_ref()?;
        Some(Unit::ALL.into_iter().filter(|u| names.iter().any(|n| n == u.name())).collect())
    }
}

/// The command line: `sn46-updater [--config P] [--control URL] [--root HEX] [--now]`, plus
/// `--self-test --state P` and `--restore-updater`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Args {
    pub config: String,
    pub control: String,
    pub root: [u8; 32],
    /// Skips `not_before` and the spread, never another rule.
    pub now: bool,
    pub mode: Mode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    Round,
    /// Parse the state file and run one dry step; exit 0 when both work.
    SelfTest {
        state: String,
    },
    /// Point `updater/current` back at `updater/previous` (the fallback unit).
    RestoreUpdater,
}

impl Args {
    /// `dev` is this build's kind: only a dev build takes a control URL that is not https.
    pub fn parse(args: &[String], dev: bool) -> Result<Self, ConfigError> {
        let mut out = Self {
            config: CONFIG_PATH.into(),
            control: crate::DEFAULT_CONTROL.into(),
            root: unhex_root(crate::DEFAULT_ROOT)?,
            now: false,
            mode: Mode::Round,
        };
        let (mut self_test, mut state, mut restore) = (false, None, false);
        let mut it = args.iter();
        while let Some(a) = it.next() {
            let mut value = || it.next().cloned().ok_or_else(|| bad(&format!("{a} needs a value")));
            match a.as_str() {
                "--config" => out.config = value()?,
                "--control" => out.control = value()?,
                "--root" => out.root = unhex_root(&value()?)?,
                "--state" => state = Some(value()?),
                "--now" => out.now = true,
                "--self-test" => self_test = true,
                "--restore-updater" => restore = true,
                other => return Err(bad(&format!("unknown argument {other}"))),
            }
        }
        out.mode = match (self_test, state, restore) {
            (false, None, false) => Mode::Round,
            (true, Some(state), false) => Mode::SelfTest { state },
            (false, None, true) => Mode::RestoreUpdater,
            _ => return Err(bad("--self-test needs --state; --restore-updater stands alone")),
        };
        let control = out.control.trim_end_matches('/').to_owned();
        let https = control.starts_with("https://") && control.len() > "https://".len();
        if !https && !(dev && control.starts_with("http://")) {
            return Err(bad("the control URL is https (a dev build also takes http)"));
        }
        out.control = control;
        Ok(out)
    }

    pub fn snapshot_url(&self) -> String {
        format!("{}/v1/snapshot", self.control)
    }
}

fn bad(why: &str) -> ConfigError {
    ConfigError::Args(format!(
        "{why}\nusage: sn46-updater [--config FILE] [--control URL] [--root HEX] [--now]\n       \
         sn46-updater --self-test --state FILE | --restore-updater"
    ))
}

fn unhex_root(hex: &str) -> Result<[u8; 32], ConfigError> {
    sn46_hop::http::unhex::<32>(hex.trim().as_bytes())
        .ok_or_else(|| bad("--root is 32 bytes of hex"))
}

/// Only `validator_hotkey` is read from the signer's config.
#[derive(Debug, Deserialize)]
struct HotkeyOnly {
    validator_hotkey: String,
}

/// Only `audit_config` is read from the signer's config.
#[derive(Debug, Deserialize)]
struct AuditConfigOnly {
    audit_config: String,
}

/// The longest path taken from the signer's config.
pub const PATH_BYTES_MAX: usize = 1_024;

/// The auditor's deployment file as the signer's config names it (`audit_config`), or `None`:
/// the file the signer runs its auditor with is the one a preflight checks.
pub fn audit_config(text: &str) -> Option<String> {
    let c: AuditConfigOnly = toml::from_str(text).ok()?;
    let path = c.audit_config;
    let ok = !path.is_empty()
        && path.len() <= PATH_BYTES_MAX
        && !path.starts_with('-')
        && !path.chars().any(char::is_control);
    ok.then_some(path)
}

/// The validator's hotkey (ss58) from the signer's config, or `None`.
pub fn hotkey(text: &str) -> Option<String> {
    let h: HotkeyOnly = toml::from_str(text).ok()?;
    let ok = !h.validator_hotkey.is_empty()
        && h.validator_hotkey.len() <= 64
        && h.validator_hotkey.bytes().all(|b| b.is_ascii_alphanumeric());
    ok.then_some(h.validator_hotkey)
}

/// This host's place in the spread: sha256 of the hotkey, as a u64, mod `spread_secs`. Without
/// a hotkey the host takes the last place (it updates last, never early).
pub fn spread_offset_secs(hotkey: Option<&str>, spread_secs: u64) -> u64 {
    if spread_secs == 0 {
        return 0;
    }
    let Some(h) = hotkey else { return spread_secs.saturating_sub(1) };
    let digest = sn46_hop::crypto::sha256(h.as_bytes());
    let mut first = [0u8; 8];
    first.copy_from_slice(digest.get(..8).unwrap_or(&[0; 8]));
    let offset = u64::from_be_bytes(first).checked_rem(spread_secs).unwrap_or(0);
    debug_assert!(offset < spread_secs);
    offset
}
