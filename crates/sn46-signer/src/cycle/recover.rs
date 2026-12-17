//! After a start: what the predecessor left, read from the ledger and the chain. Nothing is kept
//! in a file: the summary, stored and signed before any send, fixes the row, and the chain says
//! whether it was sent. A mode A commit cannot be read back from the chain before its reveal, so
//! each one is journalled in the ledger when it lands ([`row_hash`], `journal`), and a start
//! before the reveal keeps the journalled commit instead of burning over it.

use sn46_chain::{ChainClient, ClientError, Committed, Landed, blocks_to_boundary, confirm_reveal};
use sn46_epoch::key_of;
use sn46_epoch::source::{Commit, EpochSource, StoredSummary};
use sn46_hop::crypto::ed25519_valid;
use sn46_hop::signed::{open_summary, summary_hash};
use sn46_payout::submit::read_back;
use sn46_types::epoch::{EpochSummary, WeightRow};
use sn46_types::ids::{Block, Uid};

use super::Primary;
use super::audit::{Auditor, audited_ok, refusal};
use super::close::{Closed, close_epoch};
use super::report::{Step, Unsent};
use super::state::{Audit, Parked};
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

/// What the chain says of a row taken up as sent and not committed by this process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Went {
    /// Not sent: no write after its claim epoch, or its window's reveal is not it.
    No,
    /// Its window's reveal blocks are still to come.
    NotYet,
    /// It went out, or may have: nothing is said.
    Maybe,
}

impl<C: ChainClient, S: EpochSource, A: Auditor> Primary<C, S, A> {
    /// After a start: the latest summary, if stored but not settled, waits for its settlement.
    /// The burn row goes first unless that summary's row still stands as sent: in mode B on the
    /// chain, in mode A as the commit the journal holds. The send step: a mode A row closed for
    /// this epoch and not committed is never sent ([`Unsent::NotReplanned`]), nor is one whose
    /// send window passed before it was sent (a late close, [`Unsent::TooLate`]): both are said
    /// here, as the process before would have said them.
    pub(super) async fn recover(&mut self, commit_reveal: bool) -> Result<Step, SignerError> {
        self.adopt_unsettled().await?;
        let stands = if commit_reveal {
            self.journalled_commit().await?
        } else {
            self.sent_row_stands().await?
        };
        let mut send = Step::default();
        if stands {
        } else if !commit_reveal {
            self.replan_unsent().await?;
        } else if let Some((parked, why)) = self.unreplanned().await? {
            let outcome = self.unsent(parked, why);
            send = Step { epoch: Some(parked.epoch), outcome };
        }
        self.state.recovered(!stands);
        Ok(send)
    }

    /// Mode A, at a start: the row taken up as sent with no commit the journal holds as landed.
    /// Closed at the boundary just passed, its send window is still open, but mode A plans
    /// nothing again: it goes unsent (`.scratch/mode-a-cadence`). The chain past the boundary
    /// after its epoch: its window passed (a late close, the predecessor stopped between its
    /// audit and its `too_late`), unless it was sent all the same (a landed commit in the
    /// journal, or the row on chain as our last write).
    async fn unreplanned(&mut self) -> Result<Option<(Parked, Unsent)>, SignerError> {
        let Some(sent) = self.state.sent().filter(|sent| sent.commit.is_none()) else {
            return Ok(None);
        };
        let epoch = sent.closed.summary.claim_epoch;
        let netuid = self.signer.config.netuid;
        let now_epoch = self.signer.chain.subnet(netuid).await?.last_epoch_block;
        let (key, hash) = (key_of(&epoch)?, sent.closed.stored.hash);
        let (why, went) = if now_epoch == epoch.end() {
            (Unsent::NotReplanned, Went::No)
        } else if now_epoch > epoch.end() {
            (Unsent::TooLate, self.sent_anyway(key).await?)
        } else {
            return Ok(None);
        };
        if went == Went::Maybe {
            return Ok(None);
        }
        let row = sent.closed.row.stored();
        let store = &self.signer.source;
        let ok = audited_ok(store, &self.signer.auditor, key, &hash).await.unwrap_or(false);
        let audit = if ok { Audit::Passed } else { Audit::NotPassed };
        let parked = Parked { epoch, audit };
        if went == Went::NotYet {
            // Its reveal window is still open: decided by a later tick (Codex pass 5).
            self.undecided = Some((parked, row));
            return Ok(None);
        }
        Ok(Some((parked, why)))
    }

    /// The row a start found unsent while its reveal window was open, once the window says: not
    /// revealed is `too_late`, said as the start would have; revealed, or a chain that cannot
    /// say, is nothing to say. Checked every tick before the settlement until then.
    pub(super) async fn decide_unsent(&mut self) -> Option<Step> {
        let (parked, row) = self.undecided.clone()?;
        match self.revealed(parked.epoch.end(), row).await {
            Went::NotYet => None,
            Went::Maybe => {
                self.undecided = None;
                None
            }
            Went::No => {
                self.undecided = None;
                let outcome = self.unsent(parked, Unsent::TooLate);
                Some(Step { epoch: Some(parked.epoch), outcome })
            }
        }
    }

    /// Whether the row taken up may have gone out after all: the journal holds a landed commit
    /// for epoch `key`, or our last write on chain, made after its claim epoch ended, is the row,
    /// or the boundary that ends its send window revealed it or may still (Codex pass 4: a commit
    /// with its landed mark lost, and a start at the boundary before the reveal lands). A chain
    /// that cannot say (an old block pruned) is taken as yes: nothing is said that may be untrue.
    async fn sent_anyway(&self, key: i64) -> Result<Went, SignerError> {
        let Some(sent) = self.state.sent() else { return Ok(Went::No) };
        let landed = self.signer.source.commit_at(key).await;
        if landed.is_ok_and(|entry| entry.is_some_and(|e| e.commit_block.is_some())) {
            return Ok(Went::Maybe);
        }
        let (chain, netuid) = (&self.signer.chain, self.signer.config.netuid);
        let us = self.our_uid().await?;
        let claim_end = sent.closed.summary.claim_epoch.end();
        let Ok(last) = chain.last_update(netuid, us).await else { return Ok(Went::Maybe) };
        if last <= claim_end {
            return Ok(Went::No);
        }
        let Ok(stored) = chain.weights_at(netuid, us, last).await else { return Ok(Went::Maybe) };
        if read_back(&sent.closed.row, &stored).is_ok() {
            return Ok(Went::Maybe);
        }
        Ok(self.revealed(claim_end, sent.closed.row.stored()).await)
    }

    /// Whether the first boundary after `claim_end`, the one a commit made in the row's send
    /// window reveals at, revealed `row` for us: read in that boundary's own reveal blocks, never
    /// from our last write, which a later write (a safety burn) may have replaced (Codex pass 5),
    /// and a block of which may hold a commit and the reveal of an earlier one. Anything the
    /// chain cannot say is a maybe.
    async fn revealed(&self, claim_end: Block, row: Vec<(Uid, u16)>) -> Went {
        let (chain, netuid) = (&self.signer.chain, self.signer.config.netuid);
        let who = &self.signer.config.validator;
        let boundary = Block::new(claim_end.get().saturating_add(1));
        let commit = Committed { landed: Landed { block: claim_end }, round: 0, boundary, row };
        match confirm_reveal(chain, netuid, who, &commit).await {
            Err(ClientError::NotRevealed) => Went::No,
            Err(ClientError::RevealPending | ClientError::BoundaryNotReached) => Went::NotYet,
            Ok(_) | Err(_) => Went::Maybe,
        }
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
                let closed = if summary.work.is_none() {
                    self.seeded(latest, summary).await?
                } else {
                    // Rebuilt at the stored summary's own price: no quote is asked for.
                    let unasked = async || Err(SignerError::StoredSummaryUnreadable);
                    let closed = close_epoch(&self.signer, summary.claim_epoch, unasked).await?;
                    if closed.stored.hash != latest.hash {
                        return Err(SignerError::OtherSummaryStored);
                    }
                    closed
                };
                self.state.adopt(closed)?;
            }
        }
        Ok(())
    }

    /// A summary with no work hash: signed before work sets were recorded, by the signer of
    /// before, and seeded unsettled by the ledger's migration (the old signer settles one epoch
    /// and closes the next in one tick, so it never stops with its latest settled). Its work is
    /// in no work set, so through the endpoint it cannot be rebuilt: it is settled from its
    /// stored bytes, which must be ours (signed with this signer's key, under their hash) and
    /// audited ok by our auditor, as they were before its row was sent. Nothing audits it again.
    /// Its standings and its row are its lines'; its start, the summary it names, gives the idle
    /// counts.
    async fn seeded(
        &self,
        latest: StoredSummary,
        summary: EpochSummary,
    ) -> Result<Closed, SignerError> {
        let signature = <[u8; 64]>::try_from(latest.signature.as_slice())
            .map_err(|_| SignerError::SeededSummaryNotOurs)?;
        let ours = self.signer.key.public_key();
        let opened = open_summary(&ours, &latest.bytes, &signature, ed25519_valid);
        if opened.as_ref() != Some(&summary) || summary_hash(&summary) != latest.hash {
            return Err(SignerError::SeededSummaryNotOurs);
        }
        let source = &self.signer.source;
        if let Some(why) = refusal(source, &self.signer.auditor, latest.key, &latest.hash).await? {
            return Err(SignerError::AuditRefused(why));
        }
        let earlier = source.start(latest.key).await?;
        let weights = summary.miners.iter().map(|line| (line.uid, line.weight)).collect();
        let burn = (summary.burn_uid, summary.burn_weight);
        let row = WeightRow::for_mode(summary.mode, weights, burn)
            .map_err(|_| SignerError::StoredSummaryUnreadable)?;
        let standings = summary.miners.iter().map(|line| line.standing).collect();
        Ok(Closed { earlier, summary, stored: latest, row, standings })
    }
}
