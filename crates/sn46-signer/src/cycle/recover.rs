//! After a start: what the predecessor left, read from the ledger and the chain. Nothing is kept
//! in a file: the summary, stored and signed before any send, fixes the row, and the chain says
//! whether it was sent. A mode A commit cannot be read back from the chain before its reveal, so
//! each one is journalled in the ledger when it lands ([`row_hash`], `journal`), and a start
//! before the reveal keeps the journalled commit instead of burning over it.

use sn46_chain::{ChainClient, Committed, Landed, blocks_to_boundary};
use sn46_epoch::key_of;
use sn46_epoch::source::{Commit, EpochSource};
use sn46_payout::submit::read_back;
use sn46_types::epoch::EpochSummary;
use sn46_types::ids::{Block, Uid};

use super::Primary;
use super::audit::{Auditor, audited_ok};
use super::close::close_epoch;
use super::report::Step;
use super::state::Audit;
use crate::SignerError;

/// What the commit journal names a row by: SHA-256 of each (UID, weight) as the chain stores
/// the row, big-endian, in order.
pub fn row_hash(row: &[(Uid, u16)]) -> [u8; 32] {
    let bytes: Vec<u8> = row
        .iter()
        .flat_map(|(uid, weight)| uid.get().to_be_bytes().into_iter().chain(weight.to_be_bytes()))
        .collect();
    sn46_hop::crypto::sha256(&bytes)
}

impl<C: ChainClient, S: EpochSource, A: Auditor> Primary<C, S, A> {
    /// After a start: the latest summary, if stored but not settled, waits for its settlement.
    /// The burn row goes first unless that summary's row still stands as sent: in mode B on the
    /// chain, in mode A as the commit the journal holds.
    pub(super) async fn recover(&mut self, commit_reveal: bool) -> Result<(), SignerError> {
        self.adopt_unsettled().await?;
        let stands = if commit_reveal {
            self.journalled_commit().await?
        } else {
            self.sent_row_stands().await?
        };
        if !commit_reveal && !stands {
            self.replan_unsent().await?;
        }
        self.state.recovered(!stands);
        Ok(())
    }

    /// Journals the mode A commit of epoch `key`'s plan once it landed: the row and the round,
    /// then the block. The round is chosen as the commit is sent, so the entry cannot be written
    /// before it; a stop in between, or a journal out of reach, leaves no landed entry, and a
    /// start then owes the burn as it did before there was a journal. Whether the journal now
    /// holds this commit as landed.
    pub(super) async fn journal(&self, key: i64, committed: &Committed) -> bool {
        let entry = Commit {
            key,
            row_hash: row_hash(&committed.row),
            reveal_round: committed.round,
            commit_block: None,
        };
        let source = &self.signer.source;
        let block = committed.landed.block.get();
        // The journal holds one commit an epoch: another one's is not marked with this block.
        // This one may be there already, landed (a write whose answer was lost): then it is done.
        match source.record_commit(&entry).await {
            Ok(kept) if kept == entry => {}
            Ok(kept) if kept == Commit { commit_block: Some(block), ..entry } => return true,
            Ok(_) | Err(_) => return false,
        }
        let landed = source.commit_landed(key, block).await;
        landed.is_ok_and(|kept| kept.is_some_and(|kept| kept.commit_block == Some(block)))
    }

    /// Mode A: the sent row's commit is journalled again while the journal does not hold it as
    /// landed (the ledger was out of reach when it landed). Until it does, a restart is not
    /// welcome ([`super::state::State::restart_welcome`]): an update's restart before the reveal
    /// would commit the burn row over a row that is on its way to being paid.
    pub(super) async fn journal_owed(&mut self) {
        let Some(sent) = self.state.unjournalled() else { return };
        let Some(commit) = sent.commit.clone() else { return };
        if self.journal(sent.closed.stored.key, &commit).await {
            self.state.journalled();
        }
    }

    /// Mode A, at a start: whether the row taken up is on chain as a commit the predecessor
    /// journalled as landed, after its claim epoch ended and with no boundary run since (so it
    /// is the one the next boundary reveals), of the row its summary gives or of the burn row,
    /// and still our last write (`LastUpdate` is its block: a burn committed since, by a start
    /// that could not read the journal or by the watchdog, replaced it). Then it is held as
    /// sent with that commit, and the reveal is checked at the paying boundary as for any
    /// commit. A journal that cannot be read is no journal.
    async fn journalled_commit(&mut self) -> Result<bool, SignerError> {
        let Some(sent) = self.state.sent() else { return Ok(false) };
        let (key, claim_end) = (sent.closed.stored.key, sent.closed.summary.claim_epoch.end());
        let real = sent.closed.row.stored();
        let Ok(Some(entry)) = self.signer.source.commit_at(key).await else { return Ok(false) };
        let Some(block) = entry.commit_block.map(Block::new) else { return Ok(false) };
        let (chain, netuid) = (&self.signer.chain, self.signer.config.netuid);
        if chain.subnet(netuid).await?.last_epoch_block != claim_end || block <= claim_end {
            return Ok(false);
        }
        if chain.last_update(netuid, self.our_uid().await?).await? != block {
            return Ok(false);
        }
        let burn = self.burn_row().await.ok().map(|burn| burn.stored());
        let rows = [Some(real), burn];
        let named = rows.into_iter().flatten().find(|row| row_hash(row) == entry.row_hash);
        let Some(row) = named else { return Ok(false) };
        let then = chain.subnet_at(netuid, block).await?;
        let after = blocks_to_boundary(block.get(), then.last_epoch_block.get(), then.tempo);
        let boundary = Block::new(block.get().saturating_add(after));
        let commit =
            Committed { landed: Landed { block }, round: entry.reveal_round, boundary, row };
        Ok(self.state.adopt_commit(commit).is_ok())
    }

    /// The failed recovery's step, under the epoch it was about: the row taken up, else the
    /// latest stored summary (the one a rebuild reads the chain for), else the chain's.
    pub(super) async fn recovery_failed(&self, error: SignerError) -> Step {
        let mut about = self.state.sent().map(|sent| sent.closed.summary.claim_epoch);
        if about.is_none()
            && let Ok(Some(latest)) = self.signer.source.latest_summary().await
            && let Ok(summary) = EpochSummary::parse(&latest.bytes)
        {
            about = Some(summary.claim_epoch);
        }
        let outcome = self.failure(error, about.map(|epoch| epoch.end())).await;
        Step { epoch: about.or(self.epoch), outcome }
    }

    /// Mode B, at a start: a summary closed at the boundary just passed whose row is not on chain
    /// was closed but never sent (the predecessor stopped in between: mainnet, 5 Dec). It is
    /// planned again, so its row goes in its own epoch after the burn; taken as sent, its epoch
    /// would go unpaid. Its audit is run again when no verdict is stored.
    async fn replan_unsent(&mut self) -> Result<(), SignerError> {
        let netuid = self.signer.config.netuid;
        let Some(sent) = self.state.sent() else { return Ok(()) };
        let claim = sent.closed.summary.claim_epoch;
        if sent.commit.is_some()
            || self.signer.chain.subnet(netuid).await?.last_epoch_block != claim.end()
        {
            return Ok(());
        }
        let key = key_of(&claim)?;
        let hash = sent.closed.stored.hash;
        let store = &self.signer.source;
        // Only the stored verdict here: an audit (minutes) waits until the owed burn is written.
        let ok = audited_ok(store, &self.signer.auditor, key, &hash).await.unwrap_or(false);
        self.state.replan(if ok { Audit::Passed } else { Audit::Deferred })?;
        Ok(())
    }

    /// Mode B, at a start: whether the row of the summary waiting for its payment is on chain as
    /// we set it in the epoch that pays it. The record of the send is durable without a file: the
    /// summary, stored and signed before any send, fixes the row (rebuilt, its hash checked), and
    /// the chain's `LastUpdate` for our UID is the block it landed at. Kept only when that block
    /// is after the claim epoch's boundary, no boundary has run since (it has not paid yet), and
    /// `Weights` equal the row; a row left from an earlier epoch or a burn, or a boundary passed
    /// while we were down, owes the burn row as before.
    async fn sent_row_stands(&self) -> Result<bool, SignerError> {
        let Some(sent) = self.state.sent() else { return Ok(false) };
        let netuid = self.signer.config.netuid;
        let claim_end = sent.closed.summary.claim_epoch.end();
        if self.signer.chain.subnet(netuid).await?.last_epoch_block != claim_end {
            return Ok(false);
        }
        let us = self.our_uid().await?;
        let last = self.signer.chain.last_update(netuid, us).await?;
        if last <= claim_end {
            return Ok(false);
        }
        // The row our last write stored, read at its block: two head reads may come from two
        // nodes behind the entrypoint's load balancer, one a block behind (mainnet 5 Dec).
        let stored = self.signer.chain.weights_at(netuid, us, last).await?;
        Ok(read_back(&sent.closed.row, &stored).is_ok())
    }

    /// The latest stored summary, when nonempty, unsettled and held neither as sent nor as
    /// planned, waits for its settlement as sent without a commit: at a start, and after a close
    /// that stored its summary but failed after (else every later close waits for it forever).
    pub(super) async fn adopt_unsettled(&mut self) -> Result<(), SignerError> {
        if !self.state.idle() {
            return Ok(());
        }
        let store = &self.signer.source;
        if let Some(latest) = store.latest_summary().await? {
            let summary = EpochSummary::parse(&latest.bytes)
                .map_err(|_| SignerError::StoredSummaryUnreadable)?;
            if !summary.miners.is_empty() && store.payout_rows(latest.key).await?.is_empty() {
                // Rebuilt at the stored summary's own price: no quote is asked for.
                let unasked = async || Err(SignerError::StoredSummaryUnreadable);
                let closed = close_epoch(&self.signer, summary.claim_epoch, unasked).await?;
                if closed.stored.hash != latest.hash {
                    return Err(SignerError::OtherSummaryStored);
                }
                self.state.adopt(closed)?;
            }
        }
        Ok(())
    }
}
