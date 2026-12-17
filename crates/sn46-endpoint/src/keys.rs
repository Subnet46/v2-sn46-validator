//! The ed25519 seeds a validator process signs with, each in its own file only its owner reads:
//! 64 hex digits, as `sn46-signer --new-key` writes them. Never printed.

use sn46_hop::crypto::SigningKey;

/// The largest key file read: the seed and white space around it.
const KEY_FILE_BYTES_MAX: u64 = 256;

/// Why a key file gave no key. The file's content is never in it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyFileError {
    #[error("key file {path}: {why}")]
    Read { path: String, why: String },
    #[error("key file {path}: not an ed25519 seed of 64 hex digits")]
    NotASeed { path: String },
}

/// The signing key whose seed is in the file at `path`.
pub fn load_key(path: &str) -> Result<SigningKey, KeyFileError> {
    let read = |why: std::io::Error| KeyFileError::Read { path: path.into(), why: why.to_string() };
    let not_a_seed = || KeyFileError::NotASeed { path: path.into() };
    if std::fs::metadata(path).map_err(read)?.len() > KEY_FILE_BYTES_MAX {
        return Err(not_a_seed());
    }
    let text = std::fs::read_to_string(path).map_err(read)?;
    let seed = sn46_epoch::deploy::hex32(&text).map_err(|_| not_a_seed())?;
    SigningKey::from_seed(&seed).map_err(|_| not_a_seed())
}
