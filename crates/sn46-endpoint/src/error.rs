//! Why a call to the ledger endpoint gave no answer of its kind: control out of reach (ask
//! again), a request control would not take (asking again changes nothing), an answer that is
//! not one, or the ledger's own refusal.

use sn46_epoch::EpochError;
use sn46_epoch::feed::wire::Refusal;

/// How the endpoint was out of reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outage {
    /// No connection, or it broke before an answer.
    NoAnswer,
    /// No whole answer within the call's deadline.
    TimedOut,
    /// The answer stopped before its end.
    Cut,
    /// 429: past the hotkey's rate for the minute. Not asked again within the call.
    Busy,
    /// A 5xx: control is up and cannot serve (its ledger or its metagraph is away).
    Status(u16),
}

impl std::fmt::Display for Outage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoAnswer => f.write_str("no answer"),
            Self::TimedOut => f.write_str("no answer in time"),
            Self::Cut => f.write_str("the answer was cut"),
            Self::Busy => f.write_str("too many requests this minute (429)"),
            Self::Status(status) => write!(f, "status {status}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EndpointError {
    /// The URL is never part of the text: a config left from the database days holds a
    /// `postgres://user:password@...` there, and this error goes to the journal.
    #[error("not the URL of a ledger endpoint (https://host; http only on this host): {0}")]
    Url(&'static str),
    /// Control is out of reach or cannot serve now: the same call may succeed later.
    #[error("the ledger endpoint {endpoint} is out of reach: {what}")]
    Down { endpoint: String, what: Outage },
    /// Control answered and would not take the request (401, 403, 409 and the like).
    #[error("the ledger endpoint {endpoint} refused the request with status {status}")]
    Rejected { endpoint: String, status: u16 },
    /// A 200 whose body is not this request's answer.
    #[error("the ledger endpoint's answer is not one: {0}")]
    Answer(&'static str),
    /// The ledger's own refusal, as the wire carries it.
    #[error("the ledger refused the request: {0:?}")]
    Refused(Refusal),
    #[error("the request does not fit the ledger endpoint's wire")]
    Request,
}

impl EndpointError {
    /// Whether control was out of reach, rather than refusing: a close waits and asks again.
    pub const fn is_outage(&self) -> bool {
        matches!(self, Self::Down { .. })
    }

    /// Whether the call is made once more at once. Never a refusal, and never past the rate.
    pub(crate) const fn retried(&self) -> bool {
        matches!(self, Self::Down { what, .. } if !matches!(what, Outage::Busy))
    }

    /// The source's error for it, for a request that cited `cited` rate cards. An outage is
    /// `EpochError::Ledger` naming the endpoint; a refusal is never one.
    pub fn into_source(self, cited: usize) -> EpochError {
        match self {
            Self::Down { .. } => EpochError::Ledger(self.to_string()),
            Self::Refused(refusal) => refusal.error(cited),
            Self::Answer(what) => EpochError::Corrupt(what),
            Self::Rejected { status: 401, .. } => EpochError::Range(
                "the ledger endpoint took no key of ours (401): the keys are not bound to the \
                 hotkey, or this clock is over 60 s off",
            ),
            Self::Rejected { status: 403, .. } => EpochError::Range(
                "the ledger endpoint refused the hotkey or the key (403): no validator permit, \
                 or a request this key may not send",
            ),
            Self::Rejected { .. } | Self::Request | Self::Url(_) => {
                EpochError::Range("the ledger endpoint refused the request")
            }
        }
    }
}
