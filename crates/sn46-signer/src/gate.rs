//! The last checks before anything is sent (experiment B's pre-submit checks that need the chain,
//! plus the P8 checks of the payout core). Any failure sends the burn row instead; a burn row
//! that fails P8 itself (a burn UID not the owner's, or ours while we are not the subnet owner
//! hotkey) sends nothing.

use sn46_chain::Metagraph as ChainGraph;
use sn46_payout::submit::{SubmitContext, SubmitRefusal, check_before_submit};
use sn46_payout::summary::Metagraph;
use sn46_types::epoch::{ConsensusMode, WeightRow};
use sn46_types::ids::{Hotkey, Uid};

use crate::burn::{BurnRefused, checked_row};

/// Mode A sends a real row only with at least this many thousandths of the validating stake:
/// under Yuma a row backed by less loses to a conflicting one and can send both pools to
/// stakers (experiment B, P5).
pub const STAKE_SHARE_MIN_PERMILLE: u32 = 500;

/// What to send this epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plan {
    /// The audited row.
    Real(WeightRow),
    /// The all-burn row, and why the real one is not sent.
    Burn { row: WeightRow, why: &'static str },
}

impl Plan {
    pub const fn row(&self) -> &WeightRow {
        match self {
            Self::Real(row) | Self::Burn { row, .. } => row,
        }
    }
}

/// Everything the gate looks at, read just before sending.
#[derive(Debug, Clone, Copy)]
pub struct Gate<'a> {
    /// The audited row (built at close).
    pub row: &'a WeightRow,
    /// The auditor signed an `ok` for this summary.
    pub audited_ok: bool,
    /// The chain's mode and commit-reveal state now.
    pub mode: ConsensusMode,
    pub commit_reveal: bool,
    pub burn_uid: Uid,
    pub metagraph: &'a Metagraph,
    pub chain: &'a ChainGraph,
    pub ours: Hotkey,
    /// Who the audited summary pays: (UID, hotkey) of its lines. Each weighted UID must still be
    /// held by that hotkey, outside the owner's coldkey, right before sending (a recycled UID
    /// would pay its new holder; signer Codex pass 1).
    pub payees: &'a [(Uid, Hotkey)],
}

/// Whether every UID the row weights is still held by the hotkey the audit paid, and not by a
/// hotkey of the owner's coldkey or the subnet owner hotkey (the chain burns what those earn).
pub fn payees_unchanged(row: &WeightRow, payees: &[(Uid, Hotkey)], chain: &ChainGraph) -> bool {
    row.entries().iter().all(|(uid, _)| {
        let expected = payees.iter().find(|(p, _)| p == uid).map(|(_, hotkey)| hotkey);
        let holder = chain.neuron(*uid);
        holder.is_some_and(|n| {
            Some(&n.hotkey) == expected
                && n.coldkey != chain.owner_coldkey
                && !chain.is_owner_hotkey(&n.hotkey)
        })
    })
}

/// Our share of the stake of validator-permit holders, in thousandths.
pub fn stake_share_permille(chain: &ChainGraph, ours: &Hotkey) -> u32 {
    let permitted = chain.neurons.iter().filter(|n| n.validator_permit);
    let total: u128 = permitted.clone().map(|n| u128::from(n.stake_rao)).sum();
    let mine: u128 = permitted.filter(|n| n.hotkey == *ours).map(|n| u128::from(n.stake_rao)).sum();
    let share = mine.saturating_mul(1_000).checked_div(total).unwrap_or(0);
    debug_assert!(share <= 1_000, "a share of a whole");
    u32::try_from(share).unwrap_or(0)
}

/// The plan for this epoch, or the refusal of the burn row itself (then nothing is sent).
pub fn plan(gate: &Gate<'_>) -> Result<Plan, BurnRefused> {
    let burn = checked_row(gate.mode, gate.burn_uid, gate.chain, &gate.ours)?;
    let submitter = gate.chain.uid_of(&gate.ours).ok_or(BurnRefused::NotRegistered)?;
    let context = SubmitContext {
        submitter,
        submitter_is_owner_hotkey: gate.chain.is_owner_hotkey(&gate.ours),
        mode: gate.mode,
        metagraph: gate.metagraph,
    };
    let burn_for = |why| Ok(Plan::Burn { row: burn.clone(), why });
    if !gate.audited_ok {
        return burn_for("audit");
    }
    if gate.row.mode() != gate.mode {
        return burn_for("mode");
    }
    if gate.commit_reveal && stake_share_permille(gate.chain, &gate.ours) < STAKE_SHARE_MIN_PERMILLE
    {
        return burn_for("stake");
    }
    if !payees_unchanged(gate.row, gate.payees, gate.chain) {
        return burn_for("payees_changed");
    }
    if let Err(refusal) = check_before_submit(gate.row, &context) {
        return burn_for(refusal_label(refusal));
    }
    debug_assert!(gate.audited_ok && gate.row.mode() == gate.mode);
    Ok(Plan::Real(gate.row.clone()))
}

const fn refusal_label(refusal: SubmitRefusal) -> &'static str {
    match refusal {
        SubmitRefusal::Mode => "mode",
        SubmitRefusal::BurnUidIsSubmitter => "burn_uid_is_ours",
        SubmitRefusal::PaysSubmitter => "pays_us",
        SubmitRefusal::BurnUidNotOwner => "burn_uid_not_owner",
    }
}
