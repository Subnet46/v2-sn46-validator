//! Mode B on the fake chain: a real row is read back and kept; a mismatched read-back (the dev
//! `--corrupt-readback`) restores the burn row once the rate limit allows (PRD P6 mode B tests).

#[path = "../../sn46-audit/tests/common/mod.rs"]
mod common;

use common::{NETUID, VALIDATOR, chain};
use sn46_chain::{ChainClient, ClientError, Refusal};
use sn46_signer::submit::{ReadBack, restore_burn, set_and_read_back};
use sn46_types::epoch::{ConsensusMode, WeightRow};
use sn46_types::ids::{Hotkey, Uid};

fn real_row() -> WeightRow {
    WeightRow::for_mode(ConsensusMode::Null, vec![(Uid::new(5), 65_535)], (Uid::new(0), 30_000))
        .unwrap()
}

#[tokio::test]
async fn a_real_row_reads_back_and_a_corrupted_read_back_puts_the_burn_row_back() {
    let fake = chain(ConsensusMode::Null, false);
    let ours = fake.client(Hotkey::from_public_key(VALIDATOR));
    let us = Uid::new(1);
    let sent = set_and_read_back(&ours, NETUID, us, &real_row(), false).await.unwrap();
    assert!(matches!(sent, ReadBack::Matched(_)));
    fake.advance(5);
    let bad = set_and_read_back(&ours, NETUID, us, &real_row(), true).await.unwrap();
    assert!(matches!(bad, ReadBack::Mismatch(_)));
    let burn = WeightRow::all_burn(ConsensusMode::Null, Uid::new(0));
    // Inside the weights rate limit the chain refuses (custom error 6): retried after it.
    let early = restore_burn(&ours, NETUID, us, &burn).await;
    assert_eq!(early, Err(ClientError::Refused(Refusal::TooFast)));
    fake.advance(5);
    restore_burn(&ours, NETUID, us, &burn).await.unwrap();
    assert_eq!(ours.weights(NETUID, us).await.unwrap(), burn.stored());
}
