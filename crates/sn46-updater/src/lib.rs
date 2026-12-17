//! The validator's updater (ADR 0024, issue 13 section 2). A systemd timer runs one round a
//! minute, as root:
//!
//! 1. Fetch control's snapshot and keep the validator release records the fleet root signed
//!    ([`release`]). The snapshot's own delegation, signature and version are not used: a record is
//!    trusted only by its root signature. A snapshot that cannot be fetched or parsed only disables
//!    new updates, downloads and new revocations.
//! 2. Gather the local facts ([`step::Local`]: reports, links, installed versions, the clock) and
//!    run the one pure transition [`step::step`] on the persisted [`state::State`]. It returns the
//!    next state and at most one effect; the driver ([`round`]) persists the state, then performs
//!    the effect through the [`host::Host`] and feeds its result back. A crash between any two
//!    effects resumes from the persisted state to the same decision.
//!
//! Every effect goes through [`host::Host`], so whole rounds are tested on an in-memory host.

pub mod config;
pub mod host;
pub mod release;
pub mod report;
pub mod round;
pub mod state;
pub mod step;

/// Built in: where the snapshot comes from (`GET {control}/v1/snapshot`).
pub const DEFAULT_CONTROL: &str = "https://control.instantnetwork.ai";
/// Built in: the fleet root's ed25519 public key, the only signer of releases (ADR 0016, 0024).
pub const DEFAULT_ROOT: &str = "2b9ddb2b5b3627edb3eda35d18c7296c1170be1d88af001c576f30c88e412e32";

/// A restarted unit must end its first tick within this, on top of [`TICK_MAX_MS`].
pub const START_MAX_MS: u64 = 60_000;
/// The signer's bound on one tick (issue 13 S2): past it the signer exits 75.
pub const TICK_MAX_MS: u64 = 1_200_000;
/// Slack for a report to reach the disk and a round to read it.
pub const REPORT_SLACK_MS: u64 = 30_000;
/// Failed link-and-restart attempts before the version being switched to is judged failed.
pub const SWITCH_ATTEMPTS_MAX: u32 = 2;
/// How often a stuck updater looks for a rollback target again.
pub const STUCK_RETRY_MS: u64 = 1_800_000;
/// Ticks past their bound (the signer's exit 75) of the judged version that fail it.
pub const STRIKES_MAX: u32 = 2;
/// The longest a unit waits between two rounds: the watchdog looks every 6 s (the signer ticks
/// every 2 s).
pub const ROUND_PERIOD_MAX_MS: u64 = 6_000;
/// Rounds failed in a row on the node after which a unit makes its connection anew.
pub const RECONNECT_AFTER: u64 = 5;
/// How long the judged version's rounds may fail without a break (its report says since when)
/// before it is failed. A unit that lost its node reconnects after [`RECONNECT_AFTER`] failed
/// rounds, 30 s for the slower unit: the bound is three such reconnects and the report's slack,
/// 120 s. A blip (a failed round or two, 2 to 12 s) and an outage the first or second reconnect
/// ends pass; a release that cannot tick is failed two minutes in, long before the 21 minutes
/// ([`TICK_MAX_MS`] + [`START_MAX_MS`]) it is kept away from a boundary.
pub const FAILING_MAX_MS: u64 = 3 * RECONNECT_AFTER * ROUND_PERIOD_MAX_MS + REPORT_SLACK_MS;
/// The exit status of a `--check` that found the host's config unusable (`EX_CONFIG`).
pub const EXIT_CONFIG: i32 = 78;
/// Effects one round may perform; a round that needs more ends and the next one goes on.
pub const EFFECTS_PER_ROUND_MAX: u32 = 48;

/// When the judged version's start check gives up: a whole legitimate tick could have ended.
pub const START_DEADLINE_MS: u64 = START_MAX_MS + TICK_MAX_MS + REPORT_SLACK_MS;
/// After the judged version first says a boundary is near (`restart_ok 0`), when its boundary
/// result must be in: the boundary is at most `TICK_MAX + START_MAX` away, then one tick.
pub const BOUNDARY_DEADLINE_MS: u64 = START_MAX_MS + 2 * TICK_MAX_MS + REPORT_SLACK_MS;
/// The longest epoch a release is judged over: the subnet's 1,800 blocks of 12 s, 6 hours.
pub const EPOCH_MAX_MS: u64 = 21_600_000;
/// The absolute end of a probation, counted from the restart onto the judged version, whatever
/// its reports say: a unit is restarted at most one epoch before the next boundary, and that
/// boundary's result is due within [`BOUNDARY_DEADLINE_MS`] of it. A release that ticks `ok` for
/// that long without one decided boundary (a close that only ever waits, a row never sent) is
/// rolled back; without this it stayed in probation for ever. 6 h 41 min 30 s.
pub const PROBATION_DEADLINE_MS: u64 = EPOCH_MAX_MS + BOUNDARY_DEADLINE_MS;
/// A report from the judged version older than this means it went silent.
pub const SILENT_MS: u64 = TICK_MAX_MS + REPORT_SLACK_MS;

sn46_types::static_check!(SWITCH_ATTEMPTS_MAX >= 1, "a switch is tried at least once");
sn46_types::static_check!(FAILING_MAX_MS == 120_000, "two minutes of failed rounds");
sn46_types::static_check!(
    FAILING_MAX_MS < TICK_MAX_MS + START_MAX_MS,
    "a release that cannot tick is failed before a boundary can come"
);
sn46_types::static_check!(START_DEADLINE_MS < STUCK_RETRY_MS, "a stuck retry outlives a start");
sn46_types::static_check!(REPORT_SLACK_MS < START_MAX_MS, "the slack is smaller than a start");
sn46_types::static_check!(
    PROBATION_DEADLINE_MS > START_DEADLINE_MS + BOUNDARY_DEADLINE_MS,
    "a probation outlives a start and one boundary's result"
);
