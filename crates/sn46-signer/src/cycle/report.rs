//! What one tick did, operation by operation. Nothing is folded into one error: a settlement that
//! failed and a close that waits are both in the report, each with the error it met, and the log
//! lines are made from it ([`TickReport::events`]).

use sn46_log::Detail;
use sn46_log::events::EpochEvent;
use sn46_types::ids::EpochId;

use crate::SignerError;

/// The operations of a tick, in the order they run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    /// The subnet's parameters and the epoch that last ended.
    Subnet,
    /// After a start: what the predecessor left.
    Recovery,
    /// The burn row owed, written before anything else is sent.
    SafetyBurn,
    /// The row waiting for its payment, settled against the chain's credits.
    Settle,
    /// The close of the epoch that ended.
    Close,
    /// The audit of a close just stored.
    Audit,
    /// The audit of a close planned again at a start, deferred until its burn was written.
    Reaudit,
    /// The planned row, sent.
    Send,
}

impl Operation {
    pub const ALL: [Self; 8] = [
        Self::Subnet,
        Self::Recovery,
        Self::SafetyBurn,
        Self::Settle,
        Self::Close,
        Self::Audit,
        Self::Reaudit,
        Self::Send,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Subnet => "subnet read",
            Self::Recovery => "recovery",
            Self::SafetyBurn => "safety burn",
            Self::Settle => "settle",
            Self::Close => "close",
            Self::Audit => "audit",
            Self::Reaudit => "deferred audit",
            Self::Send => "send",
        }
    }
}

/// What an operation waits for: not a failure, it is tried again at the next tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wait {
    /// The ledger has not recorded the epoch's watermark yet.
    Watermark,
    /// The ledger endpoint is out of reach, or control cannot reach the ledger: the close is
    /// made when it answers, over everything settled meanwhile.
    LedgerEndpoint,
    /// No TAO price quote.
    Quote,
    /// The summary before this one is not settled: its carried balances are the close's start.
    PreviousUnsettled,
    /// The boundary that pays the sent row has not run, or its reveal is not all on chain.
    Payment,
    /// The chain's weights rate limit.
    RateLimit,
    /// The boundary is too close to commit for it.
    TooLateToCommit,
    /// The owed burn row goes first and is not written yet.
    BurnFirst,
}

impl Wait {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Watermark => "watermark",
            Self::LedgerEndpoint => "ledger_endpoint",
            Self::Quote => "quote",
            Self::PreviousUnsettled => "previous_unsettled",
            Self::Payment => "payment",
            Self::RateLimit => "rate_limit",
            Self::TooLateToCommit => "too_late_to_commit",
            Self::BurnFirst => "burn_first",
        }
    }
}

/// Why a closed row is never sent. Decided, not a failure of the send: the row's claims carry
/// to the next close. Each is logged as `SendFailed` where it is decided (a tick may decide one
/// row unsent and send a later one), not from the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unsent {
    /// The close and its audit ended after the epoch the row is sent in (a row is paid only at
    /// the boundary after its claim epoch's successor).
    TooLate,
    /// Mode A, at a start: the row was closed and its commit is not journalled as landed. Mode A
    /// plans nothing again; the burn row goes.
    NotReplanned,
}

impl Unsent {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TooLate => "too_late",
            Self::NotReplanned => "not_replanned",
        }
    }
}

/// Why an operation failed, in one word for the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// The node answers its head but not a block this operation reads: pruned, and no archive
    /// node answered for it.
    PrunedRead,
    /// The node did not answer.
    ChainUnavailable,
    /// A runtime upgrade changed an item the client uses.
    RuntimeChanged,
    /// The chain refused, or answered something unreadable.
    Chain,
    /// The ledger did not answer or refused.
    Ledger,
    /// What the ledger holds does not fit the close.
    LedgerData,
    TimedOut,
    EmptyEpoch,
    /// A stored summary does not parse, or another one is stored for the epoch.
    StoredSummary,
    BurnRefused,
    Credits,
    Summary,
    Settlement,
    /// The auditor did not run.
    Auditor,
    /// The auditor ran and gave no signed ok.
    AuditRefused,
    Price,
    /// The cycle's state refused a move.
    Cycle,
    /// The row landed and the chain stores another one.
    ReadBack,
}

impl Why {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PrunedRead => "pruned_read",
            Self::ChainUnavailable => "chain_unavailable",
            Self::RuntimeChanged => "runtime_changed",
            Self::Chain => "chain",
            Self::Ledger => "ledger",
            Self::LedgerData => "ledger_data",
            Self::TimedOut => "timed_out",
            Self::EmptyEpoch => "empty_epoch",
            Self::StoredSummary => "stored_summary",
            Self::BurnRefused => "burn_refused",
            Self::Credits => "credits",
            Self::Summary => "summary",
            Self::Settlement => "settlement",
            Self::Auditor => "auditor",
            Self::AuditRefused => "audit_refused",
            Self::Price => "price",
            Self::Cycle => "cycle",
            Self::ReadBack => "read_back",
        }
    }
}

/// An operation's failure: the error it met, whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub error: SignerError,
    /// Set when the node did not answer a read of an old block while it answers its head: how
    /// many blocks behind the head the operation's oldest read is.
    pub pruned_behind: Option<u64>,
}

impl Failure {
    pub const fn why(&self) -> Why {
        use sn46_epoch::EpochError;
        if self.pruned_behind.is_some() {
            return Why::PrunedRead;
        }
        if self.error.is_outage() {
            return Why::ChainUnavailable;
        }
        if self.error.runtime_changed().is_some() {
            return Why::RuntimeChanged;
        }
        match &self.error {
            SignerError::Chain(_) | SignerError::Epoch(EpochError::Chain(_)) => Why::Chain,
            SignerError::Epoch(EpochError::Ledger(_)) => Why::Ledger,
            SignerError::Epoch(_) => Why::LedgerData,
            SignerError::TimedOut { .. } => Why::TimedOut,
            SignerError::EmptyEpoch => Why::EmptyEpoch,
            SignerError::StoredSummaryUnreadable
            | SignerError::OtherSummaryStored
            | SignerError::SeededSummaryNotOurs => Why::StoredSummary,
            SignerError::BurnRefused(_) => Why::BurnRefused,
            SignerError::Credits(_) => Why::Credits,
            SignerError::Summary(_) => Why::Summary,
            SignerError::Settle(_) => Why::Settlement,
            SignerError::Auditor(_) => Why::Auditor,
            SignerError::AuditRefused(_) => Why::AuditRefused,
            SignerError::NoWatermark => Why::LedgerData,
            SignerError::Price(_) => Why::Price,
            SignerError::Cycle(_) => Why::Cycle,
            SignerError::ReadBackMismatch => Why::ReadBack,
        }
    }

    /// The error, and for a pruned read how old the block is.
    fn detail(&self, operation: Operation) -> Detail {
        let text = match self.pruned_behind {
            Some(behind) => format!(
                "{} reads a block {behind} blocks behind the head; the node answers its head but \
                 no longer holds that block, and no archive node answered for it",
                operation.as_str()
            ),
            None => self.error.to_string(),
        };
        Detail::from_untrusted(&text)
    }
}

/// How one operation of a tick went.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Outcome {
    /// Nothing to do this tick.
    #[default]
    NotDue,
    Done,
    Waiting(Wait),
    Failed(Failure),
    /// The send only: decided never to go out.
    Unsent(Unsent),
}

impl Outcome {
    /// A failure that is not a read of an old block.
    pub const fn failed(error: SignerError) -> Self {
        Self::Failed(Failure { error, pruned_behind: None })
    }

    pub const fn failure(&self) -> Option<&Failure> {
        match self {
            Self::Failed(failure) => Some(failure),
            _ => None,
        }
    }

    /// Whether the operation is out of the way of the ones after it.
    pub const fn clear(&self) -> bool {
        matches!(self, Self::NotDue | Self::Done | Self::Unsent(_))
    }
}

/// An operation's outcome and the claim epoch it is about, when one is known.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Step {
    pub epoch: Option<EpochId>,
    pub outcome: Outcome,
}

impl Step {
    /// A later try of the same operation in the tick. It stands, unless nothing was due then, or
    /// it only waits to try again what already failed: the failure is what the tick reports.
    pub fn then(self, later: Self) -> Self {
        match (&self.outcome, &later.outcome) {
            (_, Outcome::NotDue) | (Outcome::Failed(_), Outcome::Waiting(_)) => self,
            _ => later,
        }
    }
}

/// Every operation of one tick.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TickReport {
    pub subnet: Step,
    pub recovery: Step,
    pub safety_burn: Step,
    pub settle: Step,
    pub close: Step,
    pub audit: Step,
    pub reaudit: Step,
    pub send: Step,
}

impl TickReport {
    pub const fn step(&self, operation: Operation) -> &Step {
        match operation {
            Operation::Subnet => &self.subnet,
            Operation::Recovery => &self.recovery,
            Operation::SafetyBurn => &self.safety_burn,
            Operation::Settle => &self.settle,
            Operation::Close => &self.close,
            Operation::Audit => &self.audit,
            Operation::Reaudit => &self.reaudit,
            Operation::Send => &self.send,
        }
    }

    /// The operations that failed, in the order they ran.
    pub fn failures(&self) -> impl Iterator<Item = (Operation, &Step, &Failure)> {
        Operation::ALL.into_iter().filter_map(|operation| {
            let step = self.step(operation);
            step.outcome.failure().map(|failure| (operation, step, failure))
        })
    }

    /// Whether an operation was refused because a runtime upgrade changed an item the client
    /// uses. Every read and write is then refused until a release made for the runtime runs.
    pub fn runtime_changed(&self) -> bool {
        self.failures().any(|(_, _, failure)| failure.error.runtime_changed().is_some())
    }

    /// Whether the node connection failed in any operation: one outage a tick, however many
    /// operations met it. A pruned read is one too: the client answers it as it answers a node
    /// that is down, and a reconnect is as due as before.
    pub fn is_outage(&self) -> bool {
        self.failures().any(|(_, _, failure)| failure.error.is_outage())
    }

    /// The log lines of the tick: one per failed operation, named for what it was doing; one
    /// `ChainUnavailable` when the node did not answer, naming the operations that met it; one
    /// `ChainSettingChanged` per item a runtime upgrade changed; `CloseWaiting` for a close that
    /// waits. `ChainUnavailable` also stands in for a failure before any epoch was read (the
    /// other events need one). An unsent row is not a failure: its `SendFailed` is logged where
    /// it was decided ([`Unsent`]).
    pub fn events(&self) -> Vec<EpochEvent> {
        let mut events = Vec::new();
        let mut down: Vec<&'static str> = Vec::new();
        let mut changed: Vec<&'static str> = Vec::new();
        for (operation, step, failure) in self.failures() {
            match (failure.why(), step.epoch) {
                (Why::ChainUnavailable, _) => down.push(operation.as_str()),
                (Why::RuntimeChanged, _) => {
                    let what = failure.error.runtime_changed().unwrap_or("runtime");
                    if !changed.contains(&what) {
                        changed.push(what);
                    }
                }
                (why, Some(epoch)) => {
                    let (why, detail) = (why.as_str(), failure.detail(operation));
                    events.push(failed(operation, epoch, why, detail));
                }
                (_, None) => {
                    let text = format!("{}: {}", operation.as_str(), failure.error);
                    let detail = Detail::from_untrusted(&text);
                    events.push(EpochEvent::ChainUnavailable { detail });
                }
            }
        }
        events.extend(changed.into_iter().map(|what| EpochEvent::ChainSettingChanged { what }));
        if !down.is_empty() {
            let detail = Detail::from_untrusted(&format!("chain unavailable: {}", down.join(", ")));
            events.push(EpochEvent::ChainUnavailable { detail });
        }
        if let (Outcome::Waiting(wait), Some(epoch)) = (&self.close.outcome, self.close.epoch) {
            events.push(EpochEvent::CloseWaiting { epoch, why: wait.as_str() });
        }
        events
    }
}

/// The event of a failed operation: what could not be done for the epoch.
fn failed(operation: Operation, epoch: EpochId, why: &'static str, detail: Detail) -> EpochEvent {
    match operation {
        Operation::Recovery | Operation::Settle => EpochEvent::SettleFailed { epoch, why, detail },
        Operation::Subnet | Operation::Close => EpochEvent::CloseFailed { epoch, why, detail },
        Operation::Audit | Operation::Reaudit => EpochEvent::AuditFailed { epoch, why, detail },
        Operation::SafetyBurn | Operation::Send => EpochEvent::SendFailed { epoch, why, detail },
    }
}

/// Counts ticks in a row that met a node outage, at most one a tick: the connection is made anew
/// after [`Self::due`] of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outages {
    seen: u32,
    after: u32,
}

impl Outages {
    /// Reconnect after `after` ticks in a row with an outage.
    pub const fn new(after: u32) -> Self {
        Self { seen: 0, after }
    }

    /// Takes one tick's report: an outage counts once, a tick without one starts over.
    pub fn note(&mut self, report: &TickReport) {
        self.seen = if report.is_outage() { self.seen.saturating_add(1) } else { 0 };
    }

    pub const fn seen(&self) -> u32 {
        self.seen
    }

    /// Whether the connection should be made anew now.
    pub const fn due(&self) -> bool {
        self.seen >= self.after
    }

    /// The connection was made anew.
    pub const fn reset(&mut self) {
        self.seen = 0;
    }
}
