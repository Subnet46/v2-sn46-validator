//! What the cycle holds between ticks, as parts that each have their own type, and the only ways
//! one moves into another. Nothing here reads the ledger or the chain.
//!
//! The parts and what each may be:
//!
//! | part | values |
//! |---|---|
//! | boundary cursor | none seen yet; the last epoch boundary acted on |
//! | recovery | owed (after a start); done |
//! | pending close | none; owed for the epoch that ended at the cursor, untried or tried |
//! | planned row | none; a stored close whose audit passed, did not pass, or is deferred |
//! | sent row | none; a stored close taken as sent, with its mode A commit or without one |
//! | burn | not owed; owed, written the way the chain takes it when it is written |
//!
//! They are not one enum, because these combinations are all legal and all occur:
//!
//! - **recovery owed** with no cursor and no pending close. A sent row may already be held (the
//!   unsettled summary was taken up and a later step of the recovery failed) and the burn may be
//!   owed (a failed recovery owes it at once);
//! - **recovery done**, any cursor from then on, with a pending close or none;
//! - **a planned row beside a sent row of an earlier epoch**: a plan whose sends kept failing past
//!   its boundary stays planned while the row before it still waits for its payment, and becomes
//!   the sent row once that one is settled;
//! - **a planned row and a pending close**: a close that failed after an older plan was kept;
//! - **burn owed beside any of them**: beside a sent row when its read-back did not match, beside a
//!   plan when the burn goes first, beside neither after a failed close.
//!
//! What is refused ([`Illegal`]): a boundary before the recovery is done or behind the cursor; a
//! plan or a sent row that would replace one whose summary has lines (its claims would never be
//! settled) or that is not of a later epoch; taking up a stored summary while a row is held; a
//! journalled commit given to anything but the uncommitted row taken up at a start.

use sn46_chain::Committed;
use sn46_types::ids::{Block, EpochId};

use super::close::Closed;

/// Whether the cycle has looked at what its predecessor left.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recovery {
    Owed,
    Done,
}

/// The close owed for the chain's epoch that ended at `to`, retried within the epoch after `to`
/// until its summary is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingClose {
    pub to: Block,
    /// It failed once already: the burn it owes has been asked for.
    pub tried: bool,
}

/// What the auditor said of a planned close.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Audit {
    /// A signed `ok` is stored: the row may go out.
    Passed,
    /// No signed `ok`: the plan is sent as the burn row and settled.
    NotPassed,
    /// Planned again at a start with no verdict stored: audited once the owed burn is written.
    Deferred,
}

/// A stored close waiting to be sent.
#[derive(Debug)]
pub struct Planned {
    pub closed: Closed,
    pub audit: Audit,
}

/// A stored close taken as sent, waiting for the boundary that pays it.
#[derive(Debug)]
pub struct Sent {
    pub closed: Closed,
    /// Mode A: the commit (its block, its reveal round and boundary, the row it must store).
    pub commit: Option<Committed>,
    /// Mode A: the journal holds the commit as landed, so a start before its reveal keeps it.
    /// Not yet: a start would burn over it, and the journal is written again every tick.
    pub journalled: bool,
}

/// How an owed burn is written under the chain's commit-reveal setting now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BurnWay {
    /// Mode B: set and read back.
    Set,
    /// Mode A: committed for the next boundary.
    Commit,
}

/// A plan parked unsent: its claim epoch and what its audit said. Its row never goes out; the
/// caller logs and reports that.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Parked {
    pub epoch: EpochId,
    pub audit: Audit,
}

/// What a boundary read meant to the cursor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seen {
    /// The first one after a start: nothing ended while we watched.
    First,
    /// The one already acted on.
    Same,
    /// A new one, `to`, after `from`, the last one acted on: the epoch that ended at `to` is
    /// owed its close (boundaries between the two were missed; their work is in that close).
    Crossed { from: Block, to: Block },
}

/// A move the state refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Illegal {
    #[error("a boundary before the recovery is done")]
    NotRecovered,
    #[error("a boundary behind the one already acted on")]
    BoundaryBehind,
    #[error("a row with unsettled claims is held where the new one would go")]
    WouldDropClaims,
    #[error("a row not of a later epoch than the one held")]
    NotLater,
    #[error("a stored summary taken up while a row is held")]
    NotIdle,
    #[error("no uncommitted sent row to plan again")]
    NothingToReplan,
    #[error("a journalled commit with no uncommitted row taken up at a start")]
    NoRowForCommit,
}

/// The cycle's state between ticks.
#[derive(Debug)]
pub struct State {
    boundary: Option<Block>,
    recovery: Recovery,
    close: Option<PendingClose>,
    planned: Option<Planned>,
    sent: Option<Sent>,
    burn_owed: bool,
}

impl Default for State {
    fn default() -> Self {
        Self::new()
    }
}

fn has_lines(closed: &Closed) -> bool {
    !closed.summary.miners.is_empty()
}

fn end(closed: &Closed) -> Block {
    closed.summary.claim_epoch.end()
}

impl State {
    /// After a start: recovery owed, nothing held.
    pub const fn new() -> Self {
        Self {
            boundary: None,
            recovery: Recovery::Owed,
            close: None,
            planned: None,
            sent: None,
            burn_owed: false,
        }
    }

    pub const fn boundary(&self) -> Option<Block> {
        self.boundary
    }

    pub const fn recovery(&self) -> Recovery {
        self.recovery
    }

    pub const fn pending_close(&self) -> Option<PendingClose> {
        self.close
    }

    /// Whether a restart would interrupt nothing the cycle holds: no close is owed and no row
    /// waits to be sent. A row planned and not yet sent (it waits for the rate limit, or its
    /// send failed and is tried again) is sent only in the epoch after the one it closed: a
    /// restart there costs a recovery first, and may cost the row its epoch.
    pub const fn restart_welcome(&self) -> bool {
        self.close.is_none() && self.planned.is_none() && self.unjournalled().is_none()
    }

    /// Mode A: the commit of the sent row, while the journal does not hold it as landed. A
    /// start now would find no record of it and commit the burn row over it.
    pub const fn unjournalled(&self) -> Option<&Sent> {
        match &self.sent {
            Some(sent) if sent.commit.is_some() && !sent.journalled => Some(sent),
            _ => None,
        }
    }

    /// The journal took the sent row's commit as landed.
    pub const fn journalled(&mut self) {
        if let Some(sent) = self.sent.as_mut() {
            sent.journalled = true;
        }
    }

    pub const fn planned(&self) -> Option<&Planned> {
        self.planned.as_ref()
    }

    pub const fn sent(&self) -> Option<&Sent> {
        self.sent.as_ref()
    }

    /// The burn owed, as the chain takes it under `commit_reveal` now: commit-reveal switched off
    /// while a burn was owed is set instead (a commit would be refused forever), and the reverse.
    pub const fn burn_owed(&self, commit_reveal: bool) -> Option<BurnWay> {
        match (self.burn_owed, commit_reveal) {
            (false, _) => None,
            (true, false) => Some(BurnWay::Set),
            (true, true) => Some(BurnWay::Commit),
        }
    }

    /// Neither a planned nor a sent row is held.
    pub const fn idle(&self) -> bool {
        self.planned.is_none() && self.sent.is_none()
    }

    /// The burn row must go before anything else is sent.
    pub const fn owe_burn(&mut self) {
        self.burn_owed = true;
    }

    /// The owed burn is on chain (or committed).
    pub const fn burn_written(&mut self) {
        self.burn_owed = false;
    }

    /// Mode A, in the recovery: the row taken up at the start is on chain as `commit`, which
    /// the predecessor journalled as landed. Refused once the recovery is done and for a row
    /// that has a commit.
    pub fn adopt_commit(&mut self, commit: Committed) -> Result<(), Illegal> {
        let uncommitted = self.sent.as_mut().filter(|sent| sent.commit.is_none());
        match uncommitted {
            Some(sent) if self.recovery == Recovery::Owed => {
                sent.commit = Some(commit);
                sent.journalled = true;
                Ok(())
            }
            _ => Err(Illegal::NoRowForCommit),
        }
    }

    /// The latest stored summary, unsettled, waits for its settlement as sent without a commit.
    pub fn adopt(&mut self, closed: Closed) -> Result<(), Illegal> {
        if !self.idle() {
            return Err(Illegal::NotIdle);
        }
        self.sent = Some(Sent { closed, commit: None, journalled: false });
        Ok(())
    }

    /// Mode B, at a start: the row taken up as sent is not on chain, so it is planned again.
    pub fn replan(&mut self, audit: Audit) -> Result<(), Illegal> {
        if self.planned.is_some() || self.sent.as_ref().is_none_or(|s| s.commit.is_some()) {
            return Err(Illegal::NothingToReplan);
        }
        let closed = self.sent.take().ok_or(Illegal::NothingToReplan)?.closed;
        self.planned = Some(Planned { closed, audit });
        Ok(())
    }

    /// The recovery found what the predecessor left; `burn` is whether the burn row is owed now
    /// (not when the predecessor's row still stands as sent).
    pub const fn recovered(&mut self, burn: bool) {
        self.recovery = Recovery::Done;
        self.burn_owed = burn;
    }

    /// What `boundary`, the chain's last epoch block, is to the cursor. Crossing does not move
    /// the cursor yet ([`Self::cross`]): the row waiting for its payment is settled in between.
    pub fn see(&self, boundary: Block) -> Result<Seen, Illegal> {
        if self.recovery == Recovery::Owed {
            return Err(Illegal::NotRecovered);
        }
        match self.boundary {
            None => Ok(Seen::First),
            Some(seen) if boundary == seen => Ok(Seen::Same),
            Some(seen) if boundary > seen => Ok(Seen::Crossed { from: seen, to: boundary }),
            Some(_) => Err(Illegal::BoundaryBehind),
        }
    }

    /// Moves the cursor to `boundary`. On a crossing a plan never sent is parked (returned) and the
    /// close of the epoch that ended becomes owed, in place of any older one (the next close
    /// claims that one's work from the watermark).
    pub fn cross(&mut self, boundary: Block) -> Result<Option<Parked>, Illegal> {
        let seen = self.see(boundary)?;
        self.boundary = Some(boundary);
        let mut parked = None;
        if let Seen::Crossed { to, .. } = seen {
            parked = self.park();
            self.close = Some(PendingClose { to, tried: false });
        }
        Ok(parked)
    }

    /// The pending close stored its summary and its plan is held.
    pub const fn close_done(&mut self) {
        self.close = None;
    }

    /// The pending close failed. It stays owed unless a plan is held or its summary was taken up
    /// as sent. Whether this was its first failure, which owes the burn row (fail closed).
    pub fn close_failed(&mut self) -> bool {
        let Some(pending) = self.close else { return false };
        let stored = self.sent.as_ref().is_some_and(|s| end(&s.closed) == pending.to);
        self.close = if self.planned.is_some() || stored {
            None
        } else {
            Some(PendingClose { tried: true, ..pending })
        };
        if !pending.tried {
            self.burn_owed = true;
        }
        !pending.tried
    }

    fn later_than_held(&self, closed: &Closed) -> bool {
        let after = |held: &Closed| end(closed) > end(held);
        self.sent.as_ref().is_none_or(|s| after(&s.closed))
            && self.planned.as_ref().is_none_or(|p| after(&p.closed))
    }

    /// A stored close is planned. It may replace a plan with no lines (nothing of it is ever
    /// settled), never one with lines, and is later than every row held.
    pub fn plan(&mut self, planned: Planned) -> Result<(), Illegal> {
        if self.planned.as_ref().is_some_and(|p| has_lines(&p.closed)) {
            return Err(Illegal::WouldDropClaims);
        }
        if !self.later_than_held(&planned.closed) {
            return Err(Illegal::NotLater);
        }
        self.planned = Some(planned);
        Ok(())
    }

    /// The deferred audit of the plan ran.
    pub fn audited(&mut self, passed: bool) {
        if let Some(planned) = self.planned.as_mut() {
            debug_assert_eq!(planned.audit, Audit::Deferred, "only a deferred audit is run later");
            planned.audit = if passed { Audit::Passed } else { Audit::NotPassed };
        }
    }

    /// A plan never sent is kept for its settlement as sent without a commit, once no earlier
    /// sent row waits (returned then); until then it stays planned.
    pub fn park(&mut self) -> Option<Parked> {
        if self.sent.is_some() {
            return None;
        }
        let planned = self.planned.take()?;
        let parked = Parked { epoch: planned.closed.summary.claim_epoch, audit: planned.audit };
        self.sent = Some(Sent { closed: planned.closed, commit: None, journalled: false });
        Some(parked)
    }

    /// The plan, taken out to be sent: given back with [`Self::keep_plan`] or [`Self::mark_sent`].
    /// Refused while a sent row with lines waits for its payment: sending would drop it.
    pub fn take_plan(&mut self) -> Result<Option<Planned>, Illegal> {
        if self.planned.is_some() && self.sent.as_ref().is_some_and(|s| has_lines(&s.closed)) {
            return Err(Illegal::WouldDropClaims);
        }
        Ok(self.planned.take())
    }

    /// The plan taken out was not sent.
    pub fn keep_plan(&mut self, planned: Planned) {
        debug_assert!(self.planned.is_none(), "the plan given back is the one taken");
        self.planned = Some(planned);
    }

    /// The plan taken out was sent, in mode A with `commit`, not yet known to be journalled.
    pub fn mark_sent(&mut self, planned: Planned, commit: Option<Committed>) {
        debug_assert!(self.planned.is_none(), "the plan sent is the one taken");
        debug_assert!(self.sent.as_ref().is_none_or(|s| !has_lines(&s.closed)));
        self.sent = Some(Sent { closed: planned.closed, commit, journalled: false });
    }

    /// The sent row's payout lines are stored.
    pub fn settled(&mut self) {
        debug_assert!(self.sent.is_some(), "a settlement is of the sent row");
        self.sent = None;
    }
}
