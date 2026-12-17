//! The burn row, built and checked in one place. Four writers send it (the check at start, the
//! gate's fallback, the cycle's owed burn and the watchdog) and each sends this row or nothing:
//! a burn UID not held by the owner, or ours while we are not the subnet owner hotkey, would pay
//! someone (the P8 checks of the payout core).

use sn46_chain::Metagraph;
use sn46_epoch::view::payout_metagraph;
use sn46_payout::submit::{SubmitContext, SubmitRefusal, check_before_submit};
use sn46_types::epoch::{ConsensusMode, WeightRow};
use sn46_types::ids::{Hotkey, Uid};

/// Why no burn row may be written.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BurnRefused {
    #[error("our hotkey holds no UID on the subnet")]
    NotRegistered,
    #[error("{0}")]
    Metagraph(sn46_epoch::EpochError),
    #[error("{0}")]
    Check(SubmitRefusal),
}

/// The all-burn row on `burn_uid` for the chain's `mode`, as `ours` may send it into `graph`.
pub fn checked_row(
    mode: ConsensusMode,
    burn_uid: Uid,
    graph: &Metagraph,
    ours: &Hotkey,
) -> Result<WeightRow, BurnRefused> {
    let submitter = graph.uid_of(ours).ok_or(BurnRefused::NotRegistered)?;
    let metagraph = payout_metagraph(graph).map_err(BurnRefused::Metagraph)?;
    let context = SubmitContext {
        submitter,
        submitter_is_owner_hotkey: graph.is_owner_hotkey(ours),
        mode,
        metagraph: &metagraph,
    };
    let burn = WeightRow::all_burn(mode, burn_uid);
    check_before_submit(&burn, &context).map_err(BurnRefused::Check)?;
    debug_assert!(burn.entries().is_empty(), "the burn row weights the burn UID alone");
    Ok(burn)
}
