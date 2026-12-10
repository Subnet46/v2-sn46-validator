//! Closing an epoch, auditing it, and the gate (PRD P6: a forced audit failure leads to the burn
//! row; under 50% of the stake mode A sends burn only).

#[path = "../../sn46-audit/tests/common/mod.rs"]
mod common;

use common::{TestDb, VALIDATOR, auditor_key, chain, config, last_epoch, signer_key};
use sn46_audit::{Outcome, Subject, audit_epoch, record_verdict};
use sn46_chain::ChainClient;
use sn46_chain::fake::FakeClient;
use sn46_signer::audit::{Auditor, audited_ok};
use sn46_signer::close::close_epoch;
use sn46_signer::gate::{Gate, Plan, plan};
use sn46_signer::{Signer, SignerError};
use sn46_types::epoch::ConsensusMode;
use sn46_types::ids::Hotkey;

/// The auditor, in process, with its own key.
struct InProcess<'a> {
    signer: &'a Signer<FakeClient>,
    /// The auditor's own store, as `sn46_audit`.
    store: sn46_epoch::store::Store,
}

impl Auditor for InProcess<'_> {
    async fn audit(&self, key: i64, force_fail: bool) -> Result<(), SignerError> {
        let s = self.signer;
        let pubkey = s.key.public_key();
        let mut outcome =
            audit_epoch(&self.store, &s.chain, &s.config, key, common::expected(&pubkey))
                .await
                .unwrap();
        if force_fail {
            outcome = Outcome::Fail { why: "forced", detail: "forced".into() };
        }
        let hash = self.store.summary_at(key).await.unwrap().unwrap().hash;
        record_verdict(&self.store, &auditor_key(), Subject { key, hash }, &outcome, 1)
            .await
            .unwrap();
        Ok(())
    }
}

fn signer(db: &TestDb, client: FakeClient) -> Signer<FakeClient> {
    Signer {
        ledger: db.val_ledger.clone(),
        store: db.store.clone(),
        chain: client,
        config: config(),
        key: signer_key(),
        auditor: auditor_key().public_key(),
        hotkey: Hotkey::from_public_key(VALIDATOR),
    }
}

async fn gate_plan(s: &Signer<FakeClient>, row: &sn46_types::epoch::WeightRow, ok: bool) -> Plan {
    let params = s.chain.subnet(common::NETUID).await.unwrap();
    let graph = s.chain.metagraph(common::NETUID).await.unwrap();
    let metagraph = sn46_epoch::view::payout_metagraph(&graph).unwrap();
    plan(&Gate {
        row,
        audited_ok: ok,
        mode: params.mode,
        commit_reveal: params.commit_reveal,
        burn_uid: s.config.burn_uid,
        metagraph: &metagraph,
        chain: &graph,
        ours: s.hotkey,
        payees: &[(sn46_types::ids::Uid::new(5), Hotkey::from_public_key(common::MINER))],
    })
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_closed_epoch_audited_ok_sends_its_row_and_a_forced_failure_sends_burn() {
    let Some(db) = TestDb::new("a_closed_epoch_audited_ok_sends_its_row").await else { return };
    let fake = chain(ConsensusMode::Null, false);
    db.settle(1, &[(1, 1_000)]).await;
    fake.advance(fake.blocks_to_epoch());
    let s = signer(&db, fake.client(Hotkey::from_public_key(VALIDATOR)));
    let closed = close_epoch(&s, last_epoch(&fake).await, common::PRICE, 1).await.unwrap();
    assert_eq!(closed.summary.miners.len(), 1);
    assert!(closed.row.weight_of(sn46_types::ids::Uid::new(5)) > 0, "the miner is weighted");
    // Closing again (a restart) rebuilds the same summary, at its own price whatever the quote.
    let moved = sn46_epoch::view::PoolPrice::TaoUsdCents(common::TAO_CENTS * 2);
    let again = close_epoch(&s, last_epoch(&fake).await, moved, 2).await.unwrap();
    assert_eq!(again.stored.hash, closed.stored.hash);
    assert_eq!(again.summary.pool.units_per_alpha(), common::UNITS_PER_ALPHA);
    let auditor = InProcess { signer: &s, store: db.audit_store.clone() };
    auditor.audit(closed.stored.key, false).await.unwrap();
    let ok =
        audited_ok(&s.store, &s.auditor, closed.stored.key, &closed.stored.hash).await.unwrap();
    assert!(ok);
    assert_eq!(gate_plan(&s, &closed.row, ok).await, Plan::Real(closed.row.clone()));
    // The forced failure (X11): the latest verdict fails, so the burn row goes.
    auditor.audit(closed.stored.key, true).await.unwrap();
    let ok =
        audited_ok(&s.store, &s.auditor, closed.stored.key, &closed.stored.hash).await.unwrap();
    assert!(!ok);
    let burn = gate_plan(&s, &closed.row, ok).await;
    assert!(matches!(burn, Plan::Burn { why: "audit", .. }), "{burn:?}");
    assert!(burn.row().entries().is_empty());
    db.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn under_half_the_validating_stake_mode_a_sends_only_burn() {
    let Some(db) = TestDb::new("under_half_the_validating_stake_mode_a").await else { return };
    let fake = chain(ConsensusMode::Yuma, true);
    db.settle(1, &[(1, 1_000)]).await;
    fake.advance(fake.blocks_to_epoch());
    // A second validator with more stake than ours.
    let s = signer(&db, fake.client(Hotkey::from_public_key(VALIDATOR)));
    let closed = close_epoch(&s, last_epoch(&fake).await, common::PRICE, 1).await.unwrap();
    let graph = s.chain.metagraph(common::NETUID).await.unwrap();
    assert_eq!(sn46_signer::gate::stake_share_permille(&graph, &s.hotkey), 1_000);
    assert_eq!(gate_plan(&s, &closed.row, true).await, Plan::Real(closed.row.clone()));
    let mut thin = graph.clone();
    for n in &mut thin.neurons {
        if n.uid == sn46_types::ids::Uid::new(5) {
            n.validator_permit = true;
            n.stake_rao = 2_000_000;
        }
    }
    assert_eq!(sn46_signer::gate::stake_share_permille(&thin, &s.hotkey), 333);
    let metagraph = sn46_epoch::view::payout_metagraph(&thin).unwrap();
    let burn = plan(&Gate {
        row: &closed.row,
        audited_ok: true,
        mode: ConsensusMode::Yuma,
        commit_reveal: true,
        burn_uid: s.config.burn_uid,
        metagraph: &metagraph,
        chain: &thin,
        ours: s.hotkey,
        payees: &[(sn46_types::ids::Uid::new(5), Hotkey::from_public_key(common::MINER))],
    })
    .unwrap();
    assert!(matches!(burn, Plan::Burn { why: "stake", .. }), "{burn:?}");
    db.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_uid_recycled_after_the_audit_is_not_paid() {
    let Some(db) = TestDb::new("a_uid_recycled_after_the_audit").await else { return };
    let fake = chain(ConsensusMode::Null, false);
    db.settle(1, &[(1, 1_000)]).await;
    fake.advance(fake.blocks_to_epoch());
    let s = signer(&db, fake.client(Hotkey::from_public_key(VALIDATOR)));
    let closed = close_epoch(&s, last_epoch(&fake).await, common::PRICE, 1).await.unwrap();
    let mut graph = s.chain.metagraph(common::NETUID).await.unwrap();
    for n in &mut graph.neurons {
        if n.uid == sn46_types::ids::Uid::new(5) {
            n.hotkey = Hotkey::from_public_key([77; 32]); // a new miner took UID 5
        }
    }
    let metagraph = sn46_epoch::view::payout_metagraph(&graph).unwrap();
    let burn = plan(&Gate {
        row: &closed.row,
        audited_ok: true,
        mode: ConsensusMode::Null,
        commit_reveal: false,
        burn_uid: s.config.burn_uid,
        metagraph: &metagraph,
        chain: &graph,
        ours: s.hotkey,
        payees: &[(sn46_types::ids::Uid::new(5), Hotkey::from_public_key(common::MINER))],
    })
    .unwrap();
    assert!(matches!(burn, Plan::Burn { why: "payees_changed", .. }), "{burn:?}");
    db.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn work_under_an_orphan_watermark_is_still_claimed_by_the_next_close() {
    let Some(db) = TestDb::new("work_under_an_orphan_watermark").await else { return };
    let fake = chain(ConsensusMode::Null, false);
    db.settle(1, &[(1, 1_000)]).await;
    fake.advance(fake.blocks_to_epoch());
    // A close recorded its watermark and died before storing its summary.
    let orphan = last_epoch(&fake).await;
    let mark = db.ledger.epoch_watermark().await.unwrap();
    db.store.record_watermark(sn46_epoch::key_of(&orphan).unwrap(), mark, 1).await.unwrap();
    fake.advance(fake.blocks_to_epoch());
    let s = signer(&db, fake.client(Hotkey::from_public_key(VALIDATOR)));
    let closed = close_epoch(&s, last_epoch(&fake).await, common::PRICE, 1).await.unwrap();
    let line = closed.summary.miners.first().expect("the orphaned work is claimed");
    assert_eq!(line.claim.units().get(), 1_000);
    db.finish().await;
}
