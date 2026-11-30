//! Commit-reveal v4 (experiments B and P): a row is encrypted to a future drand round and
//! committed; the chain decrypts it at the first epoch boundary after the commit, but only if the
//! pulse of that round is already stored then. A commit whose round is not stored in time waits
//! one more epoch and is dropped with no event, so a missing reveal event is a failed submission.
//!
//! The round is chosen from the chain alone: its stored round, the blocks to the boundary and its
//! real block time measured from `Timestamp.Now` (never an assumed 12 s, the v1 bug that dropped
//! every commit on the fast image).

use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use sn46_types::epoch::WeightRow;
use sn46_types::ids::Hotkey;
use tle::curves::drand::TinyBLS381;
use tle::ibe::fullident::Identity;
use tle::stream_ciphers::AESGCMStreamCipherProvider;
use w3f_bls::EngineBLS;

use crate::{ClientError, Head, row_lists};

/// Drand quicknet's public key (hex), the network subtensor's pallet follows.
pub const QUICKNET_PUBLIC_KEY: &str = concat!(
    "83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c",
    "8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb",
    "5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a",
);
/// Quicknet's first round, in Unix seconds: round `r` is published at `genesis + (r - 1) x 3 s`.
pub const QUICKNET_GENESIS_SECS: u64 = 1_692_803_367;
/// Rounds kept between the newest round quicknet has published (by the chain's clock) and the
/// chosen one, for the chain's clock running a little behind real time.
pub const PUBLISHED_MARGIN_ROUNDS: u64 = 1;
/// Milliseconds between two quicknet rounds.
pub const DRAND_PERIOD_MILLIS: u64 = 3_000;
/// Rounds kept between the chosen round and the one the chain will have stored at the boundary:
/// the pallet's off-chain worker stores pulses a little after they appear.
pub const MARGIN_ROUNDS: u64 = 2;
/// The window real block time is measured over.
pub const BLOCK_TIME_WINDOW: u64 = 50;

/// When the next boundary comes and how fast blocks are made, as measured on chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    /// The newest drand round the chain has stored.
    pub stored_round: u64,
    /// Blocks from `now` to the epoch boundary that will reveal.
    pub blocks_to_boundary: u64,
    pub now: Head,
    /// A head `BLOCK_TIME_WINDOW` (or fewer) blocks earlier.
    pub earlier: Head,
}

/// The round to encrypt to, or `None` when the boundary is too close for any round to be both in
/// the future now and stored by then: commit after the boundary instead.
pub fn choose_round(t: Timing) -> Option<u64> {
    let blocks = t.now.block.get().checked_sub(t.earlier.block.get()).filter(|b| *b > 0)?;
    let millis = t.now.timestamp_ms.checked_sub(t.earlier.timestamp_ms)?;
    let block_millis = millis.checked_div(blocks)?;
    debug_assert!(block_millis > 0, "the chain's clock moves");
    let to_boundary = block_millis.saturating_mul(t.blocks_to_boundary);
    let rounds_until = to_boundary.checked_div(DRAND_PERIOD_MILLIS)?;
    let ahead = rounds_until.checked_sub(MARGIN_ROUNDS).filter(|r| *r >= 1)?;
    let round = t.stored_round.saturating_add(ahead);
    debug_assert!(round > t.stored_round, "a committed row stays secret until its round");
    // The chain's store may lag quicknet: a round past `stored_round` can already be public, and a
    // commit to it is readable by anyone at once (Codex, 30 Nov). Never choose one.
    let floor = published_round(t.now.timestamp_ms).saturating_add(PUBLISHED_MARGIN_ROUNDS);
    if round <= floor {
        return None;
    }
    Some(round)
}

/// The newest round quicknet has published by `timestamp_ms` (0 before its genesis).
pub fn published_round(timestamp_ms: u64) -> u64 {
    let secs = timestamp_ms / 1_000;
    let since = secs.checked_sub(QUICKNET_GENESIS_SECS);
    since.map_or(0, |s| (s / (DRAND_PERIOD_MILLIS / 1_000)).saturating_add(1))
}

/// SCALE compact encoding of a length (subtensor's `Vec` prefix).
fn compact(len: usize, out: &mut Vec<u8>) {
    let n = u32::try_from(len).unwrap_or(u32::MAX);
    if n < 1 << 6 {
        out.push(u8::try_from(n << 2).unwrap_or(0));
    } else if n < 1 << 14 {
        out.extend_from_slice(&u16::try_from((n << 2) | 1).unwrap_or(0).to_le_bytes());
    } else {
        out.extend_from_slice(&((n << 2) | 2).to_le_bytes());
    }
}

/// The plaintext the chain decrypts: SCALE `(hotkey: Vec<u8>, uids: Vec<u16>, values: Vec<u16>,
/// version_key: u64)`, bittensor-drand's `WeightsTlockPayload`.
pub fn payload(hotkey: &Hotkey, row: &WeightRow, version_key: u64) -> Vec<u8> {
    let (uids, values) = row_lists(row);
    debug_assert_eq!(uids.len(), values.len());
    let mut out = Vec::with_capacity(40usize.saturating_add(uids.len().saturating_mul(4)));
    compact(hotkey.public_key().len(), &mut out);
    out.extend_from_slice(hotkey.public_key());
    for list in [&uids, &values] {
        compact(list.len(), &mut out);
        list.iter().for_each(|v| out.extend_from_slice(&v.to_le_bytes()));
    }
    out.extend_from_slice(&version_key.to_le_bytes());
    out
}

/// Encrypt `plaintext` to drand `round` (bittensor-drand's `encrypt_and_compress`).
pub fn encrypt(plaintext: &[u8], round: u64) -> Result<Vec<u8>, ClientError> {
    let key_bytes = decode_hex(QUICKNET_PUBLIC_KEY).ok_or(ClientError::Decode("drand key"))?;
    let public = <TinyBLS381 as EngineBLS>::PublicKeyGroup::deserialize_compressed(&*key_bytes)
        .map_err(|_| ClientError::Decode("drand key"))?;
    let identity = Identity::new(b"", vec![Sha256::digest(round.to_be_bytes()).to_vec()]);
    let mut secret = [0u8; 32];
    OsRng.fill_bytes(&mut secret);
    let ciphertext = tle::tlock::tle::<TinyBLS381, AESGCMStreamCipherProvider, OsRng>(
        public, secret, plaintext, identity, OsRng,
    )
    .map_err(|_| ClientError::Decode("timelock encryption"))?;
    let mut out = Vec::new();
    ciphertext.serialize_compressed(&mut out).map_err(|_| ClientError::Decode("ciphertext"))?;
    debug_assert!(!out.is_empty());
    Ok(out)
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let pairs = text.as_bytes().chunks(2);
    pairs.map(|p| u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok()).collect()
}
