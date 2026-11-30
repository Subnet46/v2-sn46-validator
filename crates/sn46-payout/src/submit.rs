//! The last checks on a row before the signer sends it, and the check of what landed (P8).
//!
//! The chain-side checks of experiment B (`sn46_types::epoch::PreSubmitCheck`: mode, permit, stake
//! margin, payees and pool unchanged, reveal, staleness) need chain reads and live in the signer.
//! What is decided by the row and the metagraph alone is here:
//!
//! - **The burn UID is not the submitter's own UID.** The chain drops a validator's weight on
//!   itself, so the burn entry would vanish and the miners would share the whole pool (the row test
//!   `a_burn_entry_the_chain_drops_hands_the_whole_pool_to_the_miners`).
//! - **No payee is the submitter.** Same reason, the other way round: its weight is dropped and
//!   every other share grows.
//! - **The burn UID is held by the owner's coldkey** (overnight review V1), even for the all-burn
//!   row.
//! - **What landed is what was sent.** Read back from `Weights[netuid, validator]` after the row
//!   landed (mode B) or revealed (mode A), it equals `WeightRow::stored`, entry for entry.

use sn46_types::epoch::{ConsensusMode, WeightRow};
use sn46_types::ids::Uid;

use crate::PAYEES_MAX;
use crate::summary::Metagraph;

/// Why a row is not sent. The signer sends the burn row instead, or nothing when the burn row is
/// refused too (a burn UID that is ours or not the owner's).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SubmitRefusal {
    #[error("the row was built for another consensus mode")]
    Mode,
    #[error("the burn UID is the submitter's own UID")]
    BurnUidIsSubmitter,
    #[error("the row pays the submitter")]
    PaysSubmitter,
    #[error("the burn UID is not held by the owner's coldkey")]
    BurnUidNotOwner,
}

/// Who sends the row, and into which chain state.
#[derive(Debug, Clone, Copy)]
pub struct SubmitContext<'a> {
    /// The UID our validator hotkey holds now.
    pub submitter: Uid,
    /// The mode the chain is in now.
    pub mode: ConsensusMode,
    pub metagraph: &'a Metagraph,
}

/// The P8 checks on a row about to be sent: the all-burn row and audited rows alike.
pub fn check_before_submit(
    row: &WeightRow,
    context: &SubmitContext<'_>,
) -> Result<(), SubmitRefusal> {
    row.debug_check();
    if row.mode() != context.mode {
        return Err(SubmitRefusal::Mode);
    }
    let burn_uid = row.burn().0;
    if burn_uid == context.submitter {
        return Err(SubmitRefusal::BurnUidIsSubmitter);
    }
    if row.weight_of(context.submitter) > 0 {
        return Err(SubmitRefusal::PaysSubmitter);
    }
    if !context.metagraph.owner_holds(burn_uid) {
        return Err(SubmitRefusal::BurnUidNotOwner);
    }
    debug_assert!(row.entries().iter().all(|(uid, _)| *uid != context.submitter));
    debug_assert_ne!(burn_uid, context.submitter);
    Ok(())
}

/// What landed on chain differs from what was sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ReadBackMismatch {
    #[error("more entries read back than a row can carry")]
    TooMany,
    #[error("a UID read back twice")]
    Duplicate,
    /// The first UID (in UID order) whose weight differs, is missing on one side, or is extra.
    #[error("the weight of a UID differs from the row sent")]
    Differs { uid: Uid },
}

/// Compares the row sent with the entries read back from the chain, in any order. `Ok` only when
/// they are the same entries, burn included, weight for weight (P8).
pub fn read_back(sent: &WeightRow, landed: &[(Uid, u16)]) -> Result<(), ReadBackMismatch> {
    if landed.len() > PAYEES_MAX.saturating_add(1) {
        return Err(ReadBackMismatch::TooMany);
    }
    let mut read: Vec<(Uid, u16)> = landed.iter().copied().filter(|(_, w)| *w > 0).collect();
    read.sort_unstable_by_key(|(uid, _)| *uid);
    if !read.is_sorted_by(|a, b| a.0 < b.0) {
        return Err(ReadBackMismatch::Duplicate);
    }
    let want = sent.stored();
    debug_assert!(want.is_sorted_by(|a, b| a.0 < b.0));
    let differs = want.iter().zip(&read).find(|(a, b)| a != b);
    if let Some((a, b)) = differs {
        return Err(ReadBackMismatch::Differs { uid: a.0.min(b.0) });
    }
    debug_assert!(differs.is_none());
    if want.len() != read.len() {
        let extra =
            if want.len() > read.len() { want.get(read.len()) } else { read.get(want.len()) };
        debug_assert!(extra.is_some());
        return Err(ReadBackMismatch::Differs {
            uid: extra.map_or(sent.burn().0, |(uid, _)| *uid),
        });
    }
    debug_assert_eq!(read, want, "the same entries, weight for weight");
    Ok(())
}
