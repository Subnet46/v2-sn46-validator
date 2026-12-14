//! What a validator release is on disk and on the wire.
//!
//! - Control's snapshot is parsed structurally; its delegation, signature, `issued_at` and
//!   `version` are not used. Each record is kept only when the fleet root signed it and it is of
//!   our component and build ([`trusted_records`]).
//! - A validator record's `url` is a download base ending in `/`; `artifact` is the sha256 of
//!   `{url}SHA256SUMS`, which names the sha256 of `sn46-validator-<target>.tar.gz`.
//! - An installed version is `install_dir/<version>/` with the tarball's binaries and a [`Meta`]
//!   file (`.sn46-release`) holding its revision and the sha256 of each binary, written last: a
//!   directory without it is not installed.

use sn46_types::release::{Component, Verified, Want};
use sn46_types::snapshot::Snapshot;
use sn46_types::trust::PublicKey;

/// The binaries a release carries and the updater checks before any of them runs.
pub const BINARIES: [&str; 3] = ["sn46-signer", "sn46-audit", "sn46-updater"];
/// The meta file in a version directory.
pub const META_FILE: &str = ".sn46-release";
pub const META_BYTES_MAX: u64 = 4096;
/// The largest `SHA256SUMS` read.
pub const SUMS_BYTES_MAX: u64 = 64 * 1024;
/// The largest snapshot read.
pub const SNAPSHOT_FILE_BYTES_MAX: u64 = 16 * 1024 * 1024;
/// The largest tarball or binary hashed.
pub const ARTIFACT_BYTES_MAX: u64 = 1 << 30;
/// Lines looked at in a `SHA256SUMS`.
pub const SUMS_LINES_MAX: usize = 256;

/// This build's target triple, as release tarballs name it.
pub const TARGET: &str = if cfg!(target_arch = "aarch64") {
    "aarch64-unknown-linux-gnu"
} else {
    "x86_64-unknown-linux-gnu"
};

/// `sn46-validator-<target>`: the tarball's stem and its top directory.
pub fn bundle_name() -> String {
    format!("sn46-validator-{TARGET}")
}

/// The root-signed validator records of this build (dev or release) that a signed snapshot's
/// bytes carry, releases and revocations ([`Want::verified`], shared with the miner's updater).
/// `None` when the bytes are no snapshot.
///
/// The snapshot is only the carrier. Nothing it says about itself is believed: not its
/// delegation (a revocation still counts when the carrier's delegation has lapsed), not its
/// `issued_at`, and not its `version`, which is never read: the updater keeps no mark of the
/// newest snapshot seen that a forged high version could push out of reach. What must not go
/// backwards is kept per record, each under the root's own signature: the revoked versions and
/// the highest release seen ([`crate::state::State`]).
pub fn trusted_records(wire: &[u8], root: &PublicKey, dev: bool) -> Option<Verified> {
    let signed = sn46_hop::signed::SignedSnapshot::from_bytes(wire).ok()?;
    let snapshot = Snapshot::parse(&signed.bytes).ok()?;
    let want = Want { component: Component::Validator, dev, root };
    let records = want.verified(snapshot.releases(), sn46_hop::crypto::ed25519_valid);
    debug_assert!(records.records().iter().all(|r| r.dev() == dev));
    Some(records)
}

/// The sha256 a `SHA256SUMS` names for `file` (`<hex>  <file>` or `<hex> *<file>`).
pub fn sums_digest(text: &str, file: &str) -> Option<[u8; 32]> {
    let mut found = None;
    for line in text.lines().take(SUMS_LINES_MAX) {
        let Some((hex, name)) = line.split_once(' ') else { continue };
        let name = name.strip_prefix(' ').or_else(|| name.strip_prefix('*'));
        if name == Some(file) {
            if found.is_some() {
                return None;
            }
            found = Some(sn46_hop::http::unhex::<32>(hex.as_bytes())?);
        }
    }
    found
}

/// What the updater wrote beside an installed version: the record's version and revision, and
/// the sha256 of each binary in [`BINARIES`] order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meta {
    pub version: u32,
    pub rev: [u8; 20],
    pub digests: [[u8; 32]; 3],
}

impl Meta {
    pub fn to_text(&self) -> String {
        let mut out = format!(
            "sn46-release 1\nversion {}\nrev {}\n",
            self.version,
            sn46_hop::http::hex(&self.rev)
        );
        for (name, d) in BINARIES.iter().zip(&self.digests) {
            out.push_str(&format!("{}  {name}\n", sn46_hop::http::hex(d)));
        }
        out
    }

    pub fn parse(text: &str) -> Option<Self> {
        let mut lines = text.lines();
        (lines.next()? == "sn46-release 1").then_some(())?;
        let version = lines.next()?.strip_prefix("version ")?;
        (!version.is_empty() && version.bytes().all(|b| b.is_ascii_digit())).then_some(())?;
        let version: u32 = version.parse().ok()?;
        let rev = sn46_hop::http::unhex::<20>(lines.next()?.strip_prefix("rev ")?.as_bytes())?;
        let mut digests = [[0u8; 32]; 3];
        for (slot, name) in digests.iter_mut().zip(BINARIES) {
            let (hex, n) = lines.next()?.split_once("  ")?;
            (n == name).then_some(())?;
            *slot = sn46_hop::http::unhex::<32>(hex.as_bytes())?;
        }
        lines.next().is_none().then_some(())?;
        (version > 0).then_some(Self { version, rev, digests })
    }
}
