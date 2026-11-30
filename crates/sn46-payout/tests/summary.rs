//! Building, auditing, settling and linking epoch summaries. Every `Err` has a test.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]

mod common;

use common::{
    MODES, context, epoch, hotkey, metagraph, miner, model_line, owed, pool_of, rate_cards, uid,
};
use sn46_payout::carry::CarryError;
use sn46_payout::chain::realised;
use sn46_payout::summary::{
    BuiltEpoch, Context, LinkError, LinkInputs, Metagraph, MetagraphError, MinerInput, Payee,
    SettleError, Standing, SummaryError, audit, audit_link, build_summary, burn_row, settle_epoch,
};
use sn46_types::epoch::ConsensusMode::{Null, Yuma};
use sn46_types::epoch::{
    AlphaRao, ConsensusMode, Credited, CreditedError, EpochSummary, ModelLine, Pool, PoolInputs,
    TopUp, Watermarks,
};
use sn46_types::ids::RateVersion;
use sn46_types::units::{RateCard, TokenCounts, Tokens, Units};

/// Three miners: one carrying a balance, one new, one who only carries.
fn inputs() -> Vec<MinerInput> {
    let mut first = miner(1, 5_000_000, 600_000_000);
    first.models.push(sn46_types::epoch::ModelLine {
        rate: RateVersion::new(2),
        requests: 3,
        tokens: tokens(1_000, 400, 50),
        ..model_line(3_232_000)
    });
    vec![first, miner(2, 0, 300_000_000), miner(3, 77_000_000, 0)]
}

fn built(mode: ConsensusMode, pool: u64) -> BuiltEpoch {
    let (graph, rates) = (metagraph(&[1, 2, 3]), rate_cards());
    build_summary(&context(1, mode, pool_of(pool), &graph, &rates), inputs()).unwrap()
}

/// Audits `summary` in the context `built` was made in.
fn audited(summary: &EpochSummary, mode: ConsensusMode, pool: u64) -> Result<(), SummaryError> {
    let (graph, rates) = (metagraph(&[1, 2, 3]), rate_cards());
    audit(summary, &context(1, mode, pool_of(pool), &graph, &rates)).map(|_| ())
}

#[test]
fn a_built_summary_passes_its_audit_and_carries_the_row() {
    for mode in MODES {
        for pool in [0, 1, 500_000_000, 980_232_000, 980_232_001, 20_000_000_000] {
            let b = built(mode, pool);
            assert_eq!(audited(&b.summary, mode, pool), Ok(()));
            let lines = &b.summary.miners;
            assert_eq!(lines.len(), 3);
            assert_eq!(lines[0].owed, owed(603_232_000));
            assert_eq!(lines[0].claim, owed(608_232_000));
            assert_eq!(lines[2].claim, owed(77_000_000));
            for line in lines {
                assert_eq!(line.weight, b.row.weight_of(line.uid));
            }
            assert_eq!(b.summary.burn_weight, b.row.burn().1);
            assert_eq!(b.standings, vec![Standing::Payable; 3]);
        }
    }
}

#[test]
fn the_order_of_the_ledger_rows_does_not_change_the_summary() {
    let (graph, rates) = (metagraph(&[1, 2, 3]), rate_cards());
    let ctx = context(1, Yuma, pool_of(500_000_000), &graph, &rates);
    let mut shuffled = inputs();
    shuffled.reverse();
    shuffled[2].models.reverse();
    assert_eq!(build_summary(&ctx, shuffled).unwrap(), build_summary(&ctx, inputs()).unwrap());
}

#[test]
fn a_miner_who_deregistered_before_the_row_was_built_keeps_the_balance_and_gets_no_weight() {
    for mode in MODES {
        let (graph, rates) = (metagraph(&[1, 3]), rate_cards());
        let ctx = context(1, mode, pool_of(500_000_000), &graph, &rates);
        let b = build_summary(&ctx, inputs()).unwrap();
        assert_eq!(b.standings, vec![Standing::Payable, Standing::Deregistered, Standing::Payable]);
        assert_eq!(b.summary.miners[1].weight, 0);
        assert_eq!(b.summary.miners[1].claim, owed(300_000_000));
        assert_eq!(b.row.weight_of(uid(2)), 0, "a UID nobody holds would fail the whole call");
        // The pool is shared by the two who can be paid: 500M against 685M of claims.
        let paid = realised(&b.row, 500_000_000);
        assert!(paid.paid_to(uid(1)) + paid.paid_to(uid(3)) >= 499_990_000);
    }
}

#[test]
fn a_uid_that_changed_hands_pays_only_its_present_holder() {
    // Hotkey 4 used to hold UID 2 and still has a balance; hotkey 2 holds UID 2 now.
    let (graph, rates) = (metagraph(&[1, 2, 3]), rate_cards());
    let ctx = context(1, Null, pool_of(20_000_000_000), &graph, &rates);
    let mut miners = inputs();
    miners.push(MinerInput { last_uid: uid(2), ..miner(4, 123_000_000, 0) });
    let b = build_summary(&ctx, miners).unwrap();
    let lines = &b.summary.miners;
    assert_eq!((lines[1].uid, lines[1].hotkey), (uid(2), hotkey(2)));
    assert_eq!((lines[2].uid, lines[2].hotkey), (uid(2), hotkey(4)));
    assert_eq!(b.standings[1..3], [Standing::Payable, Standing::Deregistered]);
    assert!(lines[1].weight > 0);
    assert_eq!(lines[2].weight, 0);
    assert_eq!(b.row.weight_of(uid(2)), lines[1].weight, "the row pays hotkey 2's claim only");
    assert_eq!(audit(&b.summary, &ctx).map(|a| a.row), Ok(b.row));
}

#[test]
fn a_long_tail_of_departed_miners_does_not_stop_the_row() {
    // 6,000 hotkeys that have left, each still owed a little, and three that are registered: more
    // lines than a subnet has UIDs. The summary carries them all; the row pays the three.
    let (graph, rates) = (metagraph(&[1, 2, 3]), rate_cards());
    for mode in MODES {
        let ctx = context(1, mode, pool_of(20_000_000_000), &graph, &rates);
        let mut miners = inputs();
        miners.extend((1_000..7_000).map(|n| miner(n, 40, 0)));
        let b = build_summary(&ctx, miners).unwrap();
        assert_eq!(b.summary.miners.len(), 6_003);
        assert_eq!(b.row.entries().len(), 3);
        assert_eq!(b.standings.iter().filter(|s| **s == Standing::Deregistered).count(), 6_000);
        assert_eq!(audit(&b.summary, &ctx).map(|a| a.row), Ok(b.row));
    }
}

#[test]
fn a_hotkey_that_registered_again_is_paid_at_its_new_uid() {
    let rates = rate_cards();
    let graph = Metagraph::new(vec![
        Payee { hotkey: hotkey(1), uid: uid(200), owner_coldkey: false },
        Payee { hotkey: hotkey(2), uid: uid(2), owner_coldkey: false },
        Payee { hotkey: hotkey(0), uid: uid(0), owner_coldkey: true },
    ])
    .unwrap();
    let ctx = context(1, Yuma, pool_of(20_000_000_000), &graph, &rates);
    let b = build_summary(&ctx, inputs()).unwrap();
    let moved = b.summary.miners.iter().find(|line| line.hotkey == hotkey(1)).unwrap();
    assert_eq!(moved.uid, uid(200));
    assert!(moved.weight > 0);
    assert_eq!(b.row.weight_of(uid(1)), 0);
}

#[test]
fn hotkeys_of_the_owner_coldkey_and_the_burn_uid_are_never_paid() {
    let rates = rate_cards();
    let graph = Metagraph::new(vec![
        Payee { hotkey: hotkey(1), uid: uid(1), owner_coldkey: true },
        Payee { hotkey: hotkey(2), uid: uid(2), owner_coldkey: false },
        // The burn UID is held by the owner too (V1): one owner hotkey burns, the other is kept
        // out because it is the owner's.
        Payee { hotkey: hotkey(3), uid: uid(3), owner_coldkey: true },
    ])
    .unwrap();
    for mode in MODES {
        let mut ctx = context(1, mode, pool_of(20_000_000_000), &graph, &rates);
        ctx.burn_uid = uid(3);
        let b = build_summary(&ctx, inputs()).unwrap();
        assert_eq!(b.standings, vec![Standing::OwnerColdkey, Standing::Payable, Standing::BurnUid]);
        let weights: Vec<u16> = b.summary.miners.iter().map(|line| line.weight).collect();
        assert_eq!((weights[0], weights[2]), (0, 0));
        assert_eq!(b.row.entries().len(), 1);
        assert_eq!(b.row.burn().0, uid(3));
        assert_eq!(audit(&b.summary, &ctx).map(|a| a.row), Ok(b.row));
    }
}

/// A valid summary with one thing changed, and the error the audit must give.
fn refused(change: impl FnOnce(&mut EpochSummary), want: SummaryError) {
    let mut summary = built(Yuma, 500_000_000).summary;
    assert_eq!(audited(&summary, Yuma, 500_000_000), Ok(()));
    change(&mut summary);
    assert_eq!(audited(&summary, Yuma, 500_000_000), Err(want));
}

#[test]
fn work_is_paid_in_the_next_epoch_not_a_later_one() {
    let (graph, rates) = (metagraph(&[1, 2, 3]), rate_cards());
    let ctx =
        Context { pay_epoch: epoch(3), ..context(1, Yuma, pool_of(500_000_000), &graph, &rates) };
    assert!(ctx.pay_epoch.follows(&ctx.epoch), "later, but one epoch skipped");
    assert_eq!(build_summary(&ctx, inputs()).map(|_| ()), Err(SummaryError::PayEpoch));
}

#[test]
fn two_top_ups_for_one_hotkey_are_refused() {
    let (graph, rates) = (metagraph(&[1, 2, 3]), rate_cards());
    let twice = [
        TopUp { hotkey: hotkey(1), amount: owed(1) },
        TopUp { hotkey: hotkey(1), amount: owed(2) },
    ];
    let ctx = Context { top_ups: &twice, ..context(1, Yuma, pool_of(500_000_000), &graph, &rates) };
    assert_eq!(build_summary(&ctx, inputs()).map(|_| ()), Err(SummaryError::DuplicateTopUp));
}

#[test]
fn more_top_ups_than_a_summary_carries_are_refused() {
    let (graph, rates) = (metagraph(&[1, 2, 3]), rate_cards());
    let many: Vec<TopUp> =
        (1..=16_385u16).map(|n| TopUp { hotkey: hotkey(n), amount: owed(1) }).collect();
    let ctx = Context { top_ups: &many, ..context(1, Yuma, pool_of(500_000_000), &graph, &rates) };
    assert_eq!(build_summary(&ctx, inputs()).map(|_| ()), Err(SummaryError::TooManyTopUps));
    let mut summary = built(Yuma, 500_000_000).summary;
    summary.top_ups = many.clone();
    assert_eq!(audit(&summary, &ctx).map(|_| ()), Err(SummaryError::TooManyTopUps));
}

#[test]
fn a_summary_larger_than_its_canonical_limit_is_refused() {
    // 4,095 miners (and the owner) with 64 rate versions each: inside every count limit, above
    // 32 MiB of JSON.
    let uids: Vec<u16> = (1..=4_095).collect();
    let graph = metagraph(&uids);
    let base = rate_cards()[0];
    let rates: Vec<RateCard> = (1..=64u32)
        .map(|v| RateCard::new(RateVersion::new(v), base.model(), *base.price(), *base.payout()))
        .collect::<Result<_, _>>()
        .unwrap();
    let miners: Vec<MinerInput> = uids
        .iter()
        .map(|n| MinerInput {
            models: (1..=64u32)
                .map(|v| ModelLine { rate: RateVersion::new(v), ..model_line(0) })
                .collect(),
            ..miner(*n, 0, 0)
        })
        .collect();
    let ctx = context(1, Yuma, pool_of(500_000_000), &graph, &rates);
    assert_eq!(build_summary(&ctx, miners).map(|_| ()), Err(SummaryError::TooLarge));
}

#[test]
fn the_audit_refuses_duplicate_top_ups_too() {
    let (graph, rates) = (metagraph(&[1, 2, 3]), rate_cards());
    let twice = [
        TopUp { hotkey: hotkey(1), amount: owed(1) },
        TopUp { hotkey: hotkey(1), amount: owed(2) },
    ];
    let ctx = Context { top_ups: &twice, ..context(1, Yuma, pool_of(500_000_000), &graph, &rates) };
    let mut summary = built(Yuma, 500_000_000).summary;
    summary.top_ups = twice.to_vec();
    assert_eq!(audit(&summary, &ctx).map(|_| ()), Err(SummaryError::DuplicateTopUp));
}

#[test]
fn a_pool_that_cannot_be_read_back_is_refused() {
    let (graph, rates) = (metagraph(&[1, 2, 3]), rate_cards());
    let saturated = Pool::new(PoolInputs { alpha_rao: 2_000_000_000, units_per_alpha: u64::MAX });
    assert!(
        Pool::try_new(PoolInputs { alpha_rao: 2_000_000_000, units_per_alpha: u64::MAX }).is_err()
    );
    let ctx = context(1, Yuma, saturated, &graph, &rates);
    assert_eq!(build_summary(&ctx, Vec::new()).map(|_| ()), Err(SummaryError::Pool));
}

#[test]
fn the_audit_checks_the_structure_before_it_serialises() {
    // One line with far more model lines than a summary carries: above 32 MiB as JSON, so a check
    // of the bytes would build them all before refusing; the structural check refuses first.
    let (graph, rates) = (metagraph(&[1, 2, 3]), rate_cards());
    let ctx = context(1, Yuma, pool_of(500_000_000), &graph, &rates);
    let mut summary = built(Yuma, 500_000_000).summary;
    let model = summary.miners[0].models[0];
    summary.miners[0].models = vec![model; 400_000];
    assert_eq!(audit(&summary, &ctx).map(|_| ()), Err(SummaryError::TooManyModelLines { line: 0 }));
}

#[test]
fn the_audit_refuses_a_wrong_header() {
    refused(|s| s.claim_epoch = epoch(2), SummaryError::Epoch);
    refused(|s| s.pay_epoch = epoch(5), SummaryError::PayEpoch);
    refused(|s| s.watermarks = Watermarks::new(0, 1).unwrap(), SummaryError::Watermarks);
    refused(|s| s.burn_uid = uid(9), SummaryError::BurnUid);
    refused(|s| s.top_ups.push(TopUp { hotkey: hotkey(1), amount: owed(1) }), SummaryError::TopUps);
    refused(|s| s.miners[0].standing = Standing::Deregistered, SummaryError::Standing { line: 0 });
    refused(|s| s.mode = Null, SummaryError::Mode);
    refused(|s| s.previous[31] = 1, SummaryError::Previous);
    refused(|s| s.pool = pool_of(500_000_001), SummaryError::Pool);
}

#[test]
fn the_audit_refuses_lines_out_of_order_twice_or_about_nothing() {
    refused(|s| s.miners.swap(0, 1), SummaryError::LineOrder { line: 1 });
    refused(|s| s.miners.push(s.miners[2].clone()), SummaryError::LineOrder { line: 3 });
    // The same hotkey under a stale UID further down: not adjacent, still refused.
    refused(
        |s| {
            let mut again = s.miners[0].clone();
            again.uid = uid(900);
            s.miners.push(again);
        },
        SummaryError::DuplicateHotkey,
    );
    refused(|s| s.miners[2].balance_before = owed(0), SummaryError::EmptyLine { line: 2 });
    refused(
        |s| {
            let filler = s.miners[2].clone();
            s.miners = (0..16_385).map(|_| filler.clone()).collect();
        },
        SummaryError::TooManyLines,
    );
}

#[test]
fn the_audit_refuses_bad_model_lines() {
    refused(|s| s.miners[0].models.swap(0, 1), SummaryError::ModelOrder { line: 0 });
    refused(
        |s| s.miners[0].models[1] = s.miners[0].models[0],
        SummaryError::ModelOrder { line: 0 },
    );
    refused(
        |s| {
            let one = s.miners[1].models[0];
            s.miners[1].models = vec![one; 65];
        },
        SummaryError::TooManyModelLines { line: 1 },
    );
    refused(|s| s.miners[1].models[0].requests = 0, SummaryError::NoRequests { line: 1 });
    // Impossible counts cannot be written into a model line at all (T10).
    assert!(
        Tokens::new(TokenCounts { prompt: 1_000, cached: 1_001, completion: 50, reasoning: 0 })
            .is_err()
    );
    refused(
        |s| s.miners[1].models[0].rate = RateVersion::new(3),
        SummaryError::UnknownRate { line: 1 },
    );
    // One completion token fewer no longer justifies what is owed.
    refused(
        |s| retoken(&mut s.miners[1].models[0], |c| c.completion -= 1),
        SummaryError::OwedAboveRate { line: 1 },
    );
    refused(
        |s| retoken(&mut s.miners[0].models[1], |c| c.prompt -= 1),
        SummaryError::OwedAboveRate { line: 0 },
    );
}

#[test]
fn the_audit_refuses_well_formed_but_wrong_arithmetic() {
    refused(|s| s.miners[0].owed = owed(603_232_001), SummaryError::OwedSum { line: 0 });
    refused(|s| s.miners[0].models[1].owed = owed(3_231_999), SummaryError::OwedSum { line: 0 });
    refused(|s| s.miners[0].claim = owed(608_232_001), SummaryError::Claim { line: 0 });
    refused(|s| s.miners[0].balance_before = owed(4_999_999), SummaryError::Claim { line: 0 });
    refused(|s| s.miners[2].balance_before = owed(u64::MAX), SummaryError::Claim { line: 2 });
    refused(|s| s.miners[1].uid = uid(1), SummaryError::Uid { line: 1 });
    refused(|s| s.miners[1].weight += 1, SummaryError::Weight { line: 1 });
    refused(|s| s.miners[2].weight = 0, SummaryError::Weight { line: 2 });
    refused(|s| s.burn_weight += 1, SummaryError::BurnWeight);
    // A row that still adds up, with weight moved from one miner to another.
    refused(
        |s| {
            s.miners[0].weight -= 1;
            s.miners[1].weight += 1;
        },
        SummaryError::Weight { line: 0 },
    );
    // Balance and claim changed together: the sums hold, so it is the row that gives it away
    // (and, across epochs, `audit_link`).
    refused(
        |s| {
            s.miners[2].balance_before = owed(78_000_000);
            s.miners[2].claim = owed(78_000_000);
        },
        SummaryError::Weight { line: 2 },
    );
}

#[test]
fn a_deleted_paid_line_can_still_audit_and_is_caught_by_the_chain_row() {
    // Fuzz finding (summary/crash-8a76904f): one miner owed 1 unit of a pool of 15. Under Yuma the
    // burn is the largest entry, 65,535, with or without the miner's 4,681. Delete the line and
    // the summary describes an epoch in which nobody served: consistent, and not what happened.
    let (graph, rates) = (metagraph(&[1]), rate_cards());
    let ctx = context(1, Yuma, pool_of(15), &graph, &rates);
    let honest = build_summary(&ctx, vec![miner(1, 1, 0)]).unwrap();
    assert_eq!((honest.summary.miners[0].weight, honest.summary.burn_weight), (4_681, u16::MAX));
    let mut forged = honest.summary.clone();
    forged.miners.clear();
    let audited = audit(&forged, &ctx).unwrap();
    // The row on chain is the honest one; the forged summary's row is not it.
    assert_eq!(honest.row.stored(), vec![(uid(0), u16::MAX), (uid(1), 4_681)]);
    assert_eq!(audited.row.stored(), vec![(uid(0), u16::MAX)]);
    // And the miner's balance of 1 has nowhere to have gone.
    let settled = settle_epoch(&honest.summary, &honest.standings, &credits(1, &[]), None).unwrap();
    let mut next = honest.summary.clone();
    next.claim_epoch = epoch(2);
    next.pay_epoch = epoch(3);
    let link = |next: &EpochSummary| audit_link(&LinkInputs { settlement: &settled, next });
    assert_eq!(link(&next), Ok(()));
    next.miners.clear();
    assert_eq!(link(&next), Err(LinkError::BalanceDropped));
    // Since P1 a Null row is built the same way, so the same deletion audits there too: in both
    // modes only the read-back of the row on chain (P8) catches it.
    let ctx = context(1, Null, pool_of(15), &graph, &rates);
    let honest = build_summary(&ctx, vec![miner(1, 1, 0)]).unwrap();
    assert_eq!((honest.summary.miners[0].weight, honest.summary.burn_weight), (4_681, u16::MAX));
    let mut forged = honest.summary.clone();
    forged.miners.clear();
    let audited = audit(&forged, &ctx).unwrap();
    assert_ne!(audited.row.stored(), honest.row.stored());
}

#[test]
fn a_pool_read_from_json_cannot_carry_a_made_up_value() {
    // Closed in `sn46-types`: `Pool` used to derive `Deserialize`, so a stored pool could carry any
    // `value`. It is now rebuilt from its two inputs when read; a `value` in the JSON is not used.
    let json = r#"{"alpha_rao":15,"units_per_alpha":1000000000,"value":999999}"#;
    let read: sn46_types::epoch::Pool = serde_json::from_str(json).unwrap();
    assert_eq!(read.value(), Units::new(15));
    assert_eq!(sn46_payout::row::pool_value(&read), 15);
    assert_eq!(read, pool_of(15));
    // And a pool whose value does not fit is refused outright.
    let huge = r#"{"alpha_rao":2000000000,"units_per_alpha":18446744073709551615}"#;
    assert!(serde_json::from_str::<sn46_types::epoch::Pool>(huge).is_err());
}

#[test]
fn sums_that_do_not_fit_are_refused_when_building() {
    let (graph, rates) = (metagraph(&[1, 2, 3]), rate_cards());
    let ctx = context(1, Null, pool_of(500_000_000), &graph, &rates);
    let overflowing = miner(1, u64::MAX, 600_000_000);
    assert_eq!(build_summary(&ctx, vec![overflowing]), Err(SummaryError::Claim { line: 0 }));
    let too_many: Vec<MinerInput> = (1..=16_385).map(|n| miner(n, 1, 0)).collect();
    assert_eq!(build_summary(&ctx, too_many), Err(SummaryError::TooManyLines));
    let twice = vec![miner(1, 1, 0), miner(1, 2, 0)];
    assert_eq!(build_summary(&ctx, twice), Err(SummaryError::LineOrder { line: 1 }));
    let nothing = vec![miner(1, 0, 0)];
    assert_eq!(build_summary(&ctx, nothing), Err(SummaryError::EmptyLine { line: 0 }));
    assert_eq!(build_summary(&ctx, vec![]).map(|b| b.row.burn().1), Ok(u16::MAX));
}

#[test]
fn a_metagraph_must_be_one_to_one() {
    let payee = |h, u| Payee { hotkey: hotkey(h), uid: uid(u), owner_coldkey: false };
    assert_eq!(Metagraph::new(vec![payee(1, 5), payee(2, 5)]), Err(MetagraphError::DuplicateUid));
    assert_eq!(
        Metagraph::new(vec![payee(1, 5), payee(1, 6)]),
        Err(MetagraphError::DuplicateHotkey)
    );
    let many = (0..4_097).map(|n| payee(n, n)).collect();
    assert_eq!(Metagraph::new(many), Err(MetagraphError::TooMany));
    let graph = Metagraph::new(vec![payee(1, 5), payee(2, 6)]).unwrap();
    assert_eq!(graph.find(&hotkey(2)), Some(payee(2, 6)));
    assert_eq!(graph.find(&hotkey(3)), None);
}

#[test]
fn a_zero_price_burns_the_epoch_and_carries_every_claim_as_short() {
    // P4 (kept): a price feed of 0 is an input not to trust. The row burns everything and every
    // payable line carries its whole claim as `short`, the top-up candidate, never as dust that
    // could be written off.
    let no_price = Pool::new(PoolInputs { alpha_rao: 147_600_000_000, units_per_alpha: 0 });
    let (graph, rates) = (metagraph(&[1, 2, 3]), rate_cards());
    for mode in MODES {
        let ctx = context(1, mode, no_price, &graph, &rates);
        let b = build_summary(&ctx, inputs()).unwrap();
        assert_eq!(b.row, sn46_types::epoch::WeightRow::all_burn(mode, uid(0)));
        assert!(b.summary.miners.iter().all(|line| line.weight == 0));
        let settled = settle_epoch(&b.summary, &b.standings, &credits(1, &[]), None).unwrap();
        for (line, out) in b.summary.miners.iter().zip(&settled.lines) {
            assert_eq!(out.carried.balance_after, line.claim);
            assert_eq!((out.carried.short, out.carried.dust), (line.claim, owed(0)));
        }
    }
}

// ------------------------------------------------------------------ settling

/// What the chain credited for the work of claim epoch `n`: read at the end of its pay epoch,
/// `n + 1` (C4).
fn credits(n: u64, list: &[(u16, u64)]) -> Credited {
    let per_miner = list.iter().map(|(h, rao)| (hotkey(*h), AlphaRao::new(*rao))).collect();
    Credited::new(epoch(n + 1), per_miner, AlphaRao::ZERO).unwrap()
}

#[test]
fn credit_above_one_percent_of_the_claims_raises_the_alarm() {
    // P5. Claims total 985,232,000 units at one unit per rao. Miner 3 credited 3,000,000 over its
    // claim: 3 permille, under the line. 20,000,000 over: 20 permille, an alarm. Alpha to a hotkey
    // with no line counts too.
    let b = built(Null, 500_000_000);
    let settle = |list: &[(u16, u64)]| {
        settle_epoch(&b.summary, &b.standings, &credits(1, list), None).unwrap()
    };
    let small = settle(&[(3, 80_000_000)]);
    assert_eq!((small.claimed, small.excess), (985_232_000, 3_000_000));
    assert_eq!(small.excess_alarm(), None);
    let large = settle(&[(3, 97_000_000)]);
    assert_eq!(large.excess_alarm(), Some(21), "20.3 permille, reported rounded up");
    // Just past the line: 10,000,000 over is 10.15 permille, not "10" (Codex pass 1).
    let just = settle(&[(3, 87_000_000)]);
    assert_eq!(just.excess, 10_000_000);
    assert_eq!(just.excess_alarm(), Some(11));
    // An exact ratio is reported as it is: 19,704,640 is 20 permille, not 21 (Codex pass 2).
    let exact = settle(&[(3, 96_704_640)]);
    assert_eq!((exact.excess, exact.excess_alarm()), (19_704_640, Some(20)));
    // Exactly on the line is not above it: 1% of the claims is 9,852,320.
    let on = settle(&[(3, 86_852_320)]);
    assert_eq!((on.excess, on.excess_alarm()), (9_852_320, None));
    let stray = settle(&[(44, 15_000_000)]);
    assert_eq!((stray.stray_alpha_rao, stray.excess_alarm()), (15_000_000, Some(16)));
    assert_eq!(settle(&[]).excess_alarm(), None, "nothing credited, nothing to alarm");
    // An excess with nothing claimed is always above the line.
    let (graph, rates) = (metagraph(&[1, 2, 3]), rate_cards());
    let ctx = context(1, Null, pool_of(500_000_000), &graph, &rates);
    let empty = build_summary(&ctx, vec![]).unwrap();
    let lone =
        settle_epoch(&empty.summary, &empty.standings, &credits(1, &[(9, 1)]), None).unwrap();
    assert_eq!((lone.claimed, lone.excess_alarm()), (0, Some(u32::MAX)));
}

#[test]
fn credits_settle_the_claim_epoch_they_paid_through_its_pay_epoch() {
    // C4: work of epoch 1 is paid by the row submitted in epoch 2, at epoch 2's end. Credits read
    // then settle epoch 1; credits labelled with the claim epoch itself, or a later one, do not.
    let b = built(Null, 500_000_000);
    assert_eq!((b.summary.claim_epoch, b.summary.pay_epoch), (epoch(1), epoch(2)));
    let at = |n| Credited::new(epoch(n), vec![], AlphaRao::ZERO).unwrap();
    assert_eq!(settle_epoch(&b.summary, &b.standings, &at(2), None).unwrap().epoch, epoch(1));
    for wrong in [1, 3] {
        assert_eq!(
            settle_epoch(&b.summary, &b.standings, &at(wrong), None),
            Err(SettleError::Epoch)
        );
    }
}

#[test]
fn settling_against_what_the_chain_credited() {
    let b = built(Null, 500_000_000);
    // Miner 1 as the row predicts, miner 2 nothing, miner 3 more than its claim, and a stranger.
    let predicted = realised(&b.row, 500_000_000).paid_to(uid(1));
    let credited = credits(1, &[(3, 80_000_000), (1, predicted), (44, 9)]);
    let settled = settle_epoch(&b.summary, &b.standings, &credited, None).unwrap();
    let [one, two, three] = &settled.lines[..] else { panic!() };
    assert_eq!(one.carried.applied, owed(predicted));
    assert_eq!(one.carried.balance_after, owed(608_232_000 - predicted));
    assert!(one.carried.short > owed(299_000_000), "half the claims were beyond the pool");
    assert!(one.carried.dust < owed(10_000));
    assert_eq!((two.carried.applied, two.carried.balance_after), (owed(0), owed(300_000_000)));
    assert_eq!(three.carried.balance_after, owed(0));
    assert_eq!(three.carried.excess, Units::new(3_000_000));
    assert_eq!(settled.stray_alpha_rao, 9);
    assert_eq!(settled.balance_of(&hotkey(2)), owed(300_000_000));
    assert_eq!(settled.balance_of(&hotkey(44)), owed(0));
}

#[test]
fn settling_refuses_credits_that_do_not_belong() {
    let b = built(Null, 500_000_000);
    let settle = |credited: &Credited| settle_epoch(&b.summary, &b.standings, credited, None);
    assert_eq!(settle(&credits(2, &[])), Err(SettleError::Epoch));
    // A hotkey credited twice cannot be built (T8).
    let twice = vec![(hotkey(1), AlphaRao::new(5)), (hotkey(1), AlphaRao::new(5))];
    assert_eq!(Credited::new(epoch(1), twice, AlphaRao::ZERO), Err(CreditedError::Duplicate));
    let flood: Vec<(u16, u64)> = (0..4_097).map(|n| (n, 1)).collect();
    assert_eq!(settle(&credits(1, &flood)), Err(SettleError::TooManyCredits));
    let short = &b.standings[..2];
    assert_eq!(
        settle_epoch(&b.summary, short, &credits(1, &[]), None),
        Err(SettleError::Standings)
    );
    // Summaries that never passed an audit.
    let mut twice = b.summary.clone();
    twice.miners[1].hotkey = hotkey(1);
    assert_eq!(
        settle_epoch(&twice, &b.standings, &credits(1, &[]), None),
        Err(SettleError::DuplicateHotkey)
    );
    let mut wrong_claim = b.summary.clone();
    wrong_claim.miners[1].claim = owed(1);
    assert_eq!(
        settle_epoch(&wrong_claim, &b.standings, &credits(1, &[]), None),
        Err(SettleError::Claim { line: 1 })
    );
    let mut overflowing = b.summary.clone();
    overflowing.miners[0].balance_before = owed(u64::MAX);
    assert_eq!(
        settle_epoch(&overflowing, &b.standings, &credits(1, &[]), None),
        Err(SettleError::Carry(CarryError::BalanceOverflow))
    );
}

// ------------------------------------------------------------------ the chain of balances

/// Epoch 1 settled with nothing credited to miner 2, then epoch 2 built from `balances`.
fn link(balances: &[(u16, u64)], top_ups: &[(u16, u64)], next_epoch: u64) -> Result<(), LinkError> {
    let first = built(Yuma, 500_000_000);
    let predicted = realised(&first.row, 500_000_000);
    let credited = credits(1, &[(1, predicted.paid_to(uid(1))), (3, predicted.paid_to(uid(3)))]);
    let settlement = settle_epoch(&first.summary, &first.standings, &credited, None).unwrap();
    assert_eq!(settlement.balance_of(&hotkey(2)), owed(300_000_000));
    let (graph, rates) = (metagraph(&[1, 2, 3, 4]), rate_cards());
    let top_ups: Vec<TopUp> =
        top_ups.iter().map(|(n, cash)| TopUp { hotkey: hotkey(*n), amount: owed(*cash) }).collect();
    let ctx = Context {
        top_ups: &top_ups,
        ..context(next_epoch, Yuma, pool_of(500_000_000), &graph, &rates)
    };
    let miners = balances.iter().map(|(n, balance)| miner(*n, *balance, 1_000)).collect();
    let next = build_summary(&ctx, miners).unwrap().summary;
    audit_link(&LinkInputs { settlement: &settlement, next: &next })
}

#[test]
fn the_next_summary_must_start_from_what_the_last_one_left() {
    // What epoch 1 leaves: miner 1 and 3 their unpaid parts, miner 2 everything.
    let first = built(Yuma, 500_000_000);
    let predicted = realised(&first.row, 500_000_000);
    let left_1 = 608_232_000 - predicted.paid_to(uid(1));
    let left_3 = 77_000_000 - predicted.paid_to(uid(3));
    let honest = [(1, left_1), (2, 300_000_000), (3, left_3)];
    assert_eq!(link(&honest, &[], 2), Ok(()));
    assert_eq!(link(&honest, &[], 7), Ok(()), "a later epoch is fine, an earlier one is not");
    assert_eq!(link(&honest, &[], 1), Err(LinkError::Epoch));
    // A newcomer starts from zero.
    let with_new = [(1, left_1), (2, 300_000_000), (3, left_3), (4, 0)];
    assert_eq!(link(&with_new, &[], 2), Ok(()));
    let gifted = [(1, left_1), (2, 300_000_000), (3, left_3), (4, 5)];
    assert_eq!(link(&gifted, &[], 2), Err(LinkError::Balance { line: 3 }));
    // One unit more or less than was left.
    let more = [(1, left_1), (2, 300_000_001), (3, left_3)];
    assert_eq!(link(&more, &[], 2), Err(LinkError::Balance { line: 1 }));
    let less = [(1, left_1 - 1), (2, 300_000_000), (3, left_3)];
    assert_eq!(link(&less, &[], 2), Err(LinkError::Balance { line: 0 }));
    // A balance cannot vanish with its line.
    assert_eq!(link(&[(1, left_1), (3, left_3)], &[], 2), Err(LinkError::BalanceDropped));
}

#[test]
fn a_next_summary_with_a_hotkey_twice_cannot_hide_a_dropped_balance() {
    // Found by review: miner 1's line twice and miner 2's line gone "finds" two balances out of
    // two. Such a summary never passed `audit`; the link refuses it outright.
    let first = built(Yuma, 500_000_000);
    let settled = settle_epoch(&first.summary, &first.standings, &credits(1, &[]), None).unwrap();
    let mut next = first.summary.clone();
    next.claim_epoch = epoch(2);
    next.pay_epoch = epoch(3);
    for line in &mut next.miners {
        line.balance_before = line.claim;
    }
    next.miners.remove(2);
    let link = |next: &EpochSummary| audit_link(&LinkInputs { settlement: &settled, next });
    assert_eq!(link(&next), Err(LinkError::BalanceDropped));
    next.miners[1] = next.miners[0].clone();
    next.miners.push(first.summary.miners[2].clone());
    next.miners[2].balance_before = next.miners[2].claim;
    assert_eq!(link(&next), Err(LinkError::DuplicateHotkey));
    // The same hole from the other side: a settlement that lists a hotkey twice.
    let mut doubled = settled.clone();
    doubled.lines.push(doubled.lines[0]);
    let inputs = LinkInputs { settlement: &doubled, next: &first.summary };
    let mut later = first.summary.clone();
    later.claim_epoch = epoch(2);
    assert_eq!(audit_link(&LinkInputs { next: &later, ..inputs }), Err(LinkError::Settlement));
}

#[test]
fn a_cash_top_up_lowers_the_next_balance_by_exactly_what_was_paid() {
    let first = built(Yuma, 500_000_000);
    let predicted = realised(&first.row, 500_000_000);
    let left_1 = 608_232_000 - predicted.paid_to(uid(1));
    let left_3 = 77_000_000 - predicted.paid_to(uid(3));
    let topped = [(1, left_1), (2, 100_000_000), (3, left_3)];
    assert_eq!(link(&topped, &[(2, 200_000_000)], 2), Ok(()));
    assert_eq!(link(&topped, &[], 2), Err(LinkError::Balance { line: 1 }));
    // Paid in full: the line may be gone.
    assert_eq!(link(&[(1, left_1), (3, left_3)], &[(2, 300_000_000)], 2), Ok(()));
    let all = [(1, left_1), (2, 300_000_000), (3, left_3)];
    assert_eq!(link(&all, &[(2, 300_000_001)], 2), Err(LinkError::TopUpAboveBalance));
    assert_eq!(link(&all, &[(4, 1)], 2), Err(LinkError::TopUpAboveBalance), "no such balance");
    // Two top-ups for one hotkey never reach the link: `build_summary` refuses them
    // (`two_top_ups_for_one_hotkey_are_refused`).
    let flood = [(1, 0), (2, 0), (3, 0), (4, 0)];
    assert_eq!(link(&all, &flood, 2), Err(LinkError::TooManyTopUps));
}

fn tokens(prompt: u64, cached: u64, completion: u64) -> Tokens {
    Tokens::new(TokenCounts { prompt, cached, completion, reasoning: 0 }).unwrap()
}

/// Changes a model line's counts; they must stay possible.
fn retoken(line: &mut sn46_types::epoch::ModelLine, change: impl FnOnce(&mut TokenCounts)) {
    let mut counts = TokenCounts::from(line.tokens);
    change(&mut counts);
    line.tokens = Tokens::new(counts).unwrap();
}

// ------------------------------------------------------------------ overnight review, 28 Nov

#[test]
fn the_burn_uid_must_be_held_by_a_hotkey_of_the_owner_coldkey() {
    // V1: the burn weight goes to whoever holds the burn UID. A context naming an ordinary
    // miner's UID would pay that miner most of the pool, and the all-burn row all of it.
    let (graph, rates) = (metagraph(&[1, 2, 3]), rate_cards());
    for mode in MODES {
        for burn in [3, 9] {
            let ctx =
                Context { burn_uid: uid(burn), ..context(1, mode, pool_of(1), &graph, &rates) };
            assert_eq!(build_summary(&ctx, inputs()), Err(SummaryError::BurnUidNotOwner));
            let mut summary = built(mode, 1).summary;
            summary.burn_uid = uid(burn);
            assert_eq!(audit(&summary, &ctx).map(|_| ()), Err(SummaryError::BurnUidNotOwner));
            assert_eq!(burn_row(mode, uid(burn), &graph), Err(SummaryError::BurnUidNotOwner));
        }
        let row = burn_row(mode, uid(0), &graph).unwrap();
        assert_eq!(row, sn46_types::epoch::WeightRow::all_burn(mode, uid(0)));
    }
}

#[test]
fn the_next_summary_must_cover_the_ledger_rows_right_after_the_last() {
    // V2: a next summary whose watermarks overlap the last pays rows twice; one that leaves a
    // gap never pays the rows in it.
    let first = built(Yuma, 500_000_000);
    let mut settled =
        settle_epoch(&first.summary, &first.standings, &credits(1, &[]), None).unwrap();
    assert_eq!(settled.watermarks, first.summary.watermarks);
    settled.watermarks = Watermarks::new(0, 10).unwrap();
    let mut next = first.summary.clone();
    next.claim_epoch = epoch(2);
    next.pay_epoch = epoch(3);
    for line in &mut next.miners {
        line.balance_before = settled.balance_of(&line.hotkey);
    }
    let link = |next: &EpochSummary| audit_link(&LinkInputs { settlement: &settled, next });
    for (from, to, want) in [
        (10, 10, Ok(())),
        (10, 20, Ok(())),
        (5, 20, Err(LinkError::Watermarks)),
        (0, 20, Err(LinkError::Watermarks)),
        (11, 20, Err(LinkError::Watermarks)),
    ] {
        next.watermarks = Watermarks::new(from, to).unwrap();
        assert_eq!(link(&next), want, "({from}, {to}]");
    }
}

#[test]
fn settling_refuses_standings_that_are_not_the_summarys() {
    // V3: the caller's standings decide who is entitled; ones that differ from the audited
    // summary's own would settle a deregistered miner as paid, or a paid one as owed nothing.
    let b = built(Null, 500_000_000);
    for (line, forged) in [(0, Standing::Deregistered), (1, Standing::OwnerColdkey)] {
        let mut standings = b.standings.clone();
        assert_ne!(standings[line], forged);
        standings[line] = forged;
        assert_eq!(
            settle_epoch(&b.summary, &standings, &credits(1, &[]), None),
            Err(SettleError::Standings)
        );
    }
}

#[test]
fn rate_cards_are_bounded_and_name_each_model_and_version_once() {
    // V6: model lines look their card up by (model, version); two cards for one key would make
    // the bound depend on which is found first.
    let graph = metagraph(&[1, 2, 3]);
    let mut rates = rate_cards();
    rates.push(rates[0]);
    let ctx = context(1, Yuma, pool_of(500_000_000), &graph, &rates);
    assert_eq!(build_summary(&ctx, inputs()), Err(SummaryError::DuplicateRate));
    let summary = built(Yuma, 500_000_000).summary;
    assert_eq!(audit(&summary, &ctx).map(|_| ()), Err(SummaryError::DuplicateRate));
    let many: Vec<RateCard> = (0..=sn46_payout::RATES_MAX as u32)
        .map(|v| {
            let card = rate_cards()[0];
            RateCard::new(RateVersion::new(v), card.model(), *card.price(), *card.payout()).unwrap()
        })
        .collect();
    let ctx = context(1, Yuma, pool_of(500_000_000), &graph, &many);
    assert_eq!(build_summary(&ctx, inputs()), Err(SummaryError::TooManyRates));
}
