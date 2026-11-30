//! The P8 checks before a row is sent and the read-back after it landed.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use common::{MODES, TOP, build, metagraph, pool_of, uid};
use sn46_payout::submit::{
    ReadBackMismatch, SubmitContext, SubmitRefusal, check_before_submit, read_back,
};
use sn46_types::epoch::ConsensusMode::{Null, Yuma};
use sn46_types::epoch::WeightRow;

#[test]
fn a_row_goes_out_only_without_the_submitter_in_it_and_with_the_owners_burn_uid() {
    // Validator at UID 7, miners 1 and 2, the owner at UID 0 (the burn UID).
    let graph = metagraph(&[1, 2, 7]);
    for mode in MODES {
        let ctx = SubmitContext { submitter: uid(7), mode, metagraph: &graph };
        let row = build(mode, pool_of(1_000), 0, &[(1, 300), (2, 100)]).row;
        assert_eq!(check_before_submit(&row, &ctx), Ok(()));
        assert_eq!(check_before_submit(&WeightRow::all_burn(mode, uid(0)), &ctx), Ok(()));
        // The submitter as a payee: its weight would be dropped and every other share grow.
        let paying = build(mode, pool_of(1_000), 0, &[(1, 300), (7, 100)]).row;
        assert_eq!(check_before_submit(&paying, &ctx), Err(SubmitRefusal::PaysSubmitter));
        // The submitter as the burn UID: the burn entry would vanish, the miners share everything.
        let ours = SubmitContext { submitter: uid(0), mode, metagraph: &graph };
        assert_eq!(check_before_submit(&row, &ours), Err(SubmitRefusal::BurnUidIsSubmitter));
        // A burn UID the owner does not hold pays whoever holds it, even in the all-burn row.
        let stranger = WeightRow::all_burn(mode, uid(2));
        assert_eq!(check_before_submit(&stranger, &ctx), Err(SubmitRefusal::BurnUidNotOwner));
        // A row built for the other mode.
        let other = if mode == Yuma { Null } else { Yuma };
        let wrong = SubmitContext { submitter: uid(7), mode: other, metagraph: &graph };
        assert_eq!(check_before_submit(&row, &wrong), Err(SubmitRefusal::Mode));
    }
}

#[test]
fn what_landed_must_be_what_was_sent_entry_for_entry() {
    let row = build(Yuma, pool_of(1_000_000), 0, &[(1, 600_000), (2, 300_000)]).row;
    let sent = row.stored();
    assert_eq!(sent, vec![(uid(0), 10_923), (uid(1), TOP), (uid(2), 32_767)]);
    // In any order, with zero entries the chain may keep: the same row.
    let shuffled = vec![(uid(2), 32_767), (uid(5), 0), (uid(0), 10_923), (uid(1), TOP)];
    assert_eq!(read_back(&row, &shuffled), Ok(()));
    // One weight off, one entry missing, one extra, the burn gone.
    let off = vec![(uid(0), 10_923), (uid(1), TOP), (uid(2), 32_766)];
    assert_eq!(read_back(&row, &off), Err(ReadBackMismatch::Differs { uid: uid(2) }));
    let missing = vec![(uid(0), 10_923), (uid(1), TOP)];
    assert_eq!(read_back(&row, &missing), Err(ReadBackMismatch::Differs { uid: uid(2) }));
    let extra = [sent.clone(), vec![(uid(9), 1)]].concat();
    assert_eq!(read_back(&row, &extra), Err(ReadBackMismatch::Differs { uid: uid(9) }));
    let no_burn = vec![(uid(1), TOP), (uid(2), 32_767)];
    assert_eq!(read_back(&row, &no_burn), Err(ReadBackMismatch::Differs { uid: uid(0) }));
    // A deleted paid line (the summary test that audits) is caught here.
    let burn_only = WeightRow::all_burn(Yuma, uid(0));
    assert_eq!(read_back(&burn_only, &sent), Err(ReadBackMismatch::Differs { uid: uid(0) }));
    let twice = vec![(uid(0), 10_923), (uid(0), 10_923), (uid(1), TOP), (uid(2), 32_767)];
    assert_eq!(read_back(&row, &twice), Err(ReadBackMismatch::Duplicate));
    let flood: Vec<_> = (0..=4_097).map(|n| (uid(n), 1)).collect();
    assert_eq!(read_back(&row, &flood), Err(ReadBackMismatch::TooMany));
}
