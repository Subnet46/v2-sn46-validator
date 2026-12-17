//! The validator's signer (PRD P6, ADR 0009). Work collected in epoch N (by ledger watermark) is
//! paid by the row submitted during N+1 (C4):
//!
//! - [`cycle`]: the loop that does all of it at each boundary, and the state it holds between ticks
//!   ([`cycle::state`]);
//! - [`cycle::close`]: at the end of N, the facts up to the epoch's recorded watermark, the summary
//!   built, signed and stored;
//! - [`cycle::audit`]: run the independent auditor as its own process and read its signed verdict;
//! - [`gate`]: the pre-submit checks: the audited row, or the burn row on any failure;
//! - [`burn`]: the burn row, built and checked in one place for every writer of it;
//! - [`submit`]: mode A (commit, reveal confirmed) and mode B (set, read back, burn restored);
//! - [`cycle::settle`]: after the row paid, the credits settled against the claim epoch, rest
//!   carried;
//! - [`start`]: the checks before the first tick (our hotkey is a validator on the subnet);
//! - [`health`]: the report line and the round lock the updater judges a release by.
//!
//! - [`watchdog`]: the burn-only dead-man submitter, holding our hotkey; it never builds a row.
#![forbid(unsafe_code)]

#[cfg(all(feature = "dev", not(debug_assertions)))]
compile_error!("the dev feature (--corrupt-readback, --force-fail) is refused in release builds");

/// The generation of the ledger data this release writes and reads (`--formats`): 2 is the
/// summary carrying its work-set hash, kept per validator behind control's endpoint. A release
/// that prints a lower number cannot read what this one wrote; the updater never rolls back to it.
pub const FORMATS: u32 = 2;

pub mod burn;
pub mod cycle;
pub mod gate;
pub mod health;
pub mod start;
pub mod submit;
pub mod watchdog;

/// What the primary signer works with: the ledger as its validator sees it (`S`, an
/// `sn46_epoch::source::EpochSource`) and the chain (`C`).
#[derive(Debug)]
pub struct Signer<C, S> {
    pub source: S,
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
    #[error("{what} timed out")]
    TimedOut { what: &'static str },
    #[error("an epoch of no blocks")]
    EmptyEpoch,
    #[error("a stored summary does not parse")]
    StoredSummaryUnreadable,
    #[error("the burn row is refused: {0}")]
    BurnRefused(#[from] burn::BurnRefused),
    #[error("no watermark is recorded for the epoch yet")]
    NoWatermark,
    #[error("the chain's credits do not form a credit list: {0}")]
    Credits(#[from] sn46_types::epoch::CreditedError),
    #[error("summary: {0}")]
    Summary(#[from] sn46_payout::summary::SummaryError),
    #[error("the auditor did not run: {0}")]
    Auditor(String),
    /// With why: the reason of the verdict the auditor stored (bounded), or what else kept an ok
    /// from standing.
    #[error("no signed ok from the auditor: {0}")]
    AuditRefused(String),
    #[error("a summary for this epoch is already stored with another hash")]
    OtherSummaryStored,
    /// A summary with no work hash (the ledger's migration seeded it unsettled) whose bytes this
    /// signer's key did not sign, or that are not stored under their own hash: never settled.
    #[error("a seeded summary is not signed by this signer's key")]
    SeededSummaryNotOurs,
    #[error("settle: {0}")]
    Settle(#[from] sn46_payout::summary::SettleError),
    #[error("price: {0}")]
    Price(#[from] sn46_audit::price::PriceError),
    #[error("the cycle refused a move: {0}")]
    Cycle(#[from] cycle::state::Illegal),
    #[error("the row read back from the chain is not the row sent")]
    ReadBackMismatch,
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
