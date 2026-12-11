//! The validator's signer (PRD P6, ADR 0009). Work collected in epoch N (by ledger watermark) is
//! paid by the row submitted during N+1 (C4):
//!
//! - [`close`]: at the end of N, record the watermark, gather the facts, build, sign and store the
//!   summary;
//! - [`audit`]: run the independent auditor as its own process and read its signed verdict;
//! - [`gate`]: the pre-submit checks: the audited row, or the burn row on any failure;
//! - [`submit`]: mode A (commit, reveal confirmed) and mode B (set, read back, burn restored);
//! - [`settle`]: after the row paid, the credits settled against the claim epoch, rest carried;
//! - [`primary`]: the loop that does all of it at each boundary;
//! - [`start`]: the checks before the first tick (our hotkey is a validator on the subnet).
//!
//! - [`watchdog`]: the burn-only dead-man submitter, holding our hotkey; it never builds a row.
#![forbid(unsafe_code)]

#[cfg(all(feature = "dev", not(debug_assertions)))]
compile_error!("the dev feature (--corrupt-readback, --force-fail) is refused in release builds");

pub mod audit;
pub mod close;
pub mod gate;
pub mod primary;
pub mod settle;
pub mod start;
pub mod submit;
pub mod watchdog;

/// What the primary signer works with.
#[derive(Debug)]
pub struct Signer<C> {
    pub ledger: sn46_ledger::Ledger,
    pub store: sn46_epoch::store::Store,
    pub chain: C,
    pub config: sn46_epoch::close::EpochConfig,
    /// Signs summaries (ed25519).
    pub key: sn46_hop::crypto::SigningKey,
    /// The auditor's public key: only its signed `ok` lets a real row out.
    pub auditor: sn46_types::trust::PublicKey,
    /// Our validator hotkey, the one the chain client signs as.
    pub hotkey: sn46_types::ids::Hotkey,
}

/// Why a step of the signer could not complete. Every one leaves the burn row in place.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SignerError {
    #[error(transparent)]
    Epoch(#[from] sn46_epoch::EpochError),
    #[error("chain: {0}")]
    Chain(#[from] sn46_chain::ClientError),
    #[error("ledger: {0}")]
    Ledger(String),
    #[error("summary: {0}")]
    Summary(#[from] sn46_payout::summary::SummaryError),
    #[error("the auditor did not run: {0}")]
    Auditor(String),
    #[error("a summary for this epoch is already stored with another hash")]
    OtherSummaryStored,
    #[error("settle: {0}")]
    Settle(#[from] sn46_payout::summary::SettleError),
    #[error("price: {0}")]
    Price(#[from] sn46_audit::price::PriceError),
}

impl SignerError {
    /// Whether it is the node connection that failed, wherever the read was made (directly, or
    /// inside an epoch read such as the paying boundary or the credits). A stuck finalized head is
    /// one (`sn46_chain::HEAD_STALL_LIMIT`): counted here, it gets the connection made anew within
    /// a couple of minutes, never an epoch later.
    pub const fn is_outage(&self) -> bool {
        matches!(
            self,
            Self::Chain(sn46_chain::ClientError::Unavailable)
                | Self::Epoch(sn46_epoch::EpochError::Chain(sn46_chain::ClientError::Unavailable))
        )
    }

    /// The item a runtime upgrade changed that the client uses: every read and write is refused
    /// until a release made for the new runtime is installed (`sn46_chain::live::USED`).
    pub const fn runtime_changed(&self) -> Option<&'static str> {
        match self {
            Self::Chain(sn46_chain::ClientError::RuntimeMismatch { item, .. })
            | Self::Epoch(sn46_epoch::EpochError::Chain(
                sn46_chain::ClientError::RuntimeMismatch { item, .. },
            )) => Some(item),
            _ => None,
        }
    }
}

impl From<sn46_ledger::LedgerError> for SignerError {
    fn from(e: sn46_ledger::LedgerError) -> Self {
        Self::Ledger(e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sn46_chain::ClientError;

    #[test]
    fn a_runtime_that_changed_an_item_we_use_is_named_however_deep_the_refusal() {
        let changed = ClientError::RuntimeMismatch { got: 502, item: "Weights" };
        assert_eq!(SignerError::Chain(changed.clone()).runtime_changed(), Some("Weights"));
        let deep = SignerError::Epoch(sn46_epoch::EpochError::Chain(changed));
        assert_eq!(deep.runtime_changed(), Some("Weights"));
        assert_eq!(SignerError::Chain(ClientError::Unavailable).runtime_changed(), None);
    }
}
