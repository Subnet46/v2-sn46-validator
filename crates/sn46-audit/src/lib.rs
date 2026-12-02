//! The independent auditor (ADR 0018). It runs as its own process with its own database role
//! (`sn46_audit`: read-only, plus insert on `validator.audit_verdicts`) and its own key. For one
//! epoch it:
//!
//! 1. reads the signer's stored summary and checks the signer's signature and the hash;
//! 2. gathers the close's facts itself (ledger rows inside the recorded watermarks, carried
//!    balances, rate cards, the chain at the epoch block);
//! 3. recomputes every settlement's owed inside the watermarks from its rate card, provider and
//!    speed step (cost-plus, ADR 0003 addendum), then runs the payout core's `audit` on the stored
//!    summary (every sum, standing, weight and the row recomputed), and rebuilds the summary from
//!    the gathered facts and compares the bytes, so a changed ledger row inside the watermarks
//!    shows;
//! 4. signs `ok` or `fail` with the reason and inserts the verdict.
//!
//! The signer sends the audited row only after an `ok` signed by the auditor's key.
#![forbid(unsafe_code)]

#[cfg(all(feature = "dev", not(debug_assertions)))]
compile_error!("the dev feature (--force-fail) is refused in release and canary builds");

use sn46_chain::ChainClient;
use sn46_epoch::close::{EpochConfig, gather};
use sn46_epoch::inputs::owed_mismatch;
use sn46_epoch::store::{Store, Verdict};
use sn46_epoch::view::paying_boundary;
use sn46_epoch::{EpochError, key_of};
use sn46_hop::crypto::{SigningKey, ed25519_valid};
use sn46_hop::signed::{open_summary, summary_hash};
use sn46_payout::chain::value;
use sn46_payout::summary::{audit, build_summary};
use sn46_types::epoch::EpochSummary;
use sn46_types::ids::Block;
use sn46_types::trust::PublicKey;
use sn46_types::units::Units;

/// What an audit decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Ok {
        lines: u32,
    },
    /// `why` is a fixed label for the log event; `detail` the full reason for the verdict row.
    Fail {
        why: &'static str,
        detail: String,
    },
}

impl Outcome {
    fn fail(why: &'static str, detail: impl Into<String>) -> Self {
        Self::Fail { why, detail: detail.into() }
    }
    pub const fn is_ok(&self) -> bool {
        matches!(self, Self::Ok { .. })
    }
}

/// Why an audit could not run at all (no verdict is written: the signer keeps the burn row).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuditError {
    #[error("no summary stored for epoch {0}")]
    NoSummary(i64),
    #[error(transparent)]
    Epoch(#[from] EpochError),
}

/// Audits the summary of epoch `key`, signed by `signer`.
pub async fn audit_epoch<C: ChainClient>(
    store: &Store,
    chain: &C,
    config: &EpochConfig,
    key: i64,
    signer: &PublicKey,
) -> Result<Outcome, AuditError> {
    let stored = store.summary_at(key).await?.ok_or(AuditError::NoSummary(key))?;
    let Ok(signature) = <[u8; 64]>::try_from(stored.signature.as_slice()) else {
        return Ok(Outcome::fail("signature", "not a 64-byte signature"));
    };
    let Some(summary) = open_summary(signer, &stored.bytes, &signature, ed25519_valid) else {
        return Ok(Outcome::fail("signature", "not the signer's signature over a summary"));
    };
    if summary_hash(&summary) != stored.hash {
        return Ok(Outcome::fail("hash", "the stored hash is not the summary's"));
    }
    if key_of(&summary.claim_epoch)? != key {
        return Ok(Outcome::fail("epoch", "the summary is for another epoch"));
    }
    let Some(to_seq) = store.watermark_at(key).await? else {
        return Ok(Outcome::fail("watermark", "no watermark recorded for the epoch"));
    };
    let facts = match gather(store, chain, config, summary.claim_epoch, to_seq).await {
        Ok(facts) => facts,
        Err(EpochError::Unsettled) => {
            return Ok(Outcome::fail("unsettled", "the previous epoch is not settled"));
        }
        Err(e) => return Err(e.into()),
    };
    if let Some(previous) = facts.previous_key
        && let Err(why) = verify_previous(store, chain, config, previous).await?
    {
        return Ok(Outcome::fail("previous settlement", why));
    }
    if let Some(bad) = owed_mismatch(&facts.work, &facts.rates) {
        let detail = format!(
            "settlement {} of the epoch is owed {} where its card pays {:?}",
            bad.index,
            bad.recorded.units().get(),
            bad.recomputed.map(|o| o.units().get())
        );
        return Ok(Outcome::fail("owed", detail));
    }
    let context = facts.context();
    if let Err(e) = audit(&summary, &context) {
        return Ok(Outcome::fail("recomputed", e.to_string()));
    }
    let rebuilt = match build_summary(&context, facts.miners.clone()) {
        Ok(built) => built.summary.to_bytes(),
        Err(e) => return Ok(Outcome::fail("rebuild", e.to_string())),
    };
    if rebuilt != stored.bytes {
        return Ok(Outcome::fail(
            "ledger",
            "the ledger inside the watermarks gives another summary",
        ));
    }
    let lines = u32::try_from(summary.miners.len()).unwrap_or(u32::MAX);
    debug_assert!(summary.miners.len() <= sn46_types::epoch::SUMMARY_LINES_MAX);
    Ok(Outcome::Ok { lines })
}

/// The previous epoch's payout lines, recomputed from its summary and what the chain credited at
/// the boundary that paid it: the carried balances this close starts from are checked, not taken
/// from the signer (signer Codex pass 1). `Err` with the reason when they do not hold.
async fn verify_previous<C: ChainClient>(
    store: &Store,
    chain: &C,
    config: &EpochConfig,
    key: i64,
) -> Result<Result<(), String>, AuditError> {
    let stored = store.summary_at(key).await?.ok_or(AuditError::NoSummary(key))?;
    let summary = EpochSummary::parse(&stored.bytes)
        .map_err(|_| EpochError::Corrupt("a stored summary does not parse"))?;
    if summary.miners.is_empty() {
        return Ok(Ok(()));
    }
    let rows = store.payout_rows(key).await?;
    if rows.len() != summary.miners.len() {
        return Ok(Err("payout lines are not the summary's lines".into()));
    }
    let Some(paid_at) =
        paying_boundary(chain, config.netuid, summary.claim_epoch.end(), &config.validator).await?
    else {
        return Ok(Err("the previous epoch has not been paid".into()));
    };
    let before = Block::new(paid_at.get().saturating_sub(1));
    let mut lines: Vec<_> = summary.miners.iter().collect();
    lines.sort_unstable_by_key(|line| line.hotkey);
    for (line, (hash, row)) in lines.into_iter().zip(&rows) {
        if *hash != stored.hash || row.hotkey != line.hotkey || row.claim != line.claim {
            return Ok(Err("a payout line does not match its summary line".into()));
        }
        let after = chain
            .hotkey_alpha_at(config.netuid, &line.hotkey, paid_at)
            .await
            .map_err(EpochError::from)?;
        let earlier = chain
            .hotkey_alpha_at(config.netuid, &line.hotkey, before)
            .await
            .map_err(EpochError::from)?;
        let credited = value(after.saturating_sub(earlier), summary.pool.units_per_alpha());
        let applied = credited.min(line.claim.units());
        let owed_after = line.claim.units().checked_sub(applied).unwrap_or(Units::ZERO);
        let kept = row.carried.units().checked_add(row.dust_written_off.units());
        if row.credited != credited || kept != Some(owed_after) {
            return Ok(Err("a carried balance is not what the credits leave".into()));
        }
    }
    Ok(Ok(()))
}

/// Which summary a verdict is on: its epoch key and hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subject {
    pub key: i64,
    pub hash: [u8; 32],
}

/// Signs and stores the verdict for `outcome` on `subject`.
pub async fn record_verdict(
    store: &Store,
    auditor: &SigningKey,
    subject: Subject,
    outcome: &Outcome,
    now_ms: u64,
) -> Result<Verdict, AuditError> {
    let Subject { key, hash } = subject;
    let ok = outcome.is_ok();
    let reason = match outcome {
        Outcome::Ok { .. } => String::new(),
        Outcome::Fail { detail, .. } => detail.clone(),
    };
    let signature = auditor.sign(&Verdict::signed_bytes(key, &hash, ok)).to_vec();
    let verdict = Verdict { key, hash, ok, reason, signature };
    store.insert_verdict(&verdict, now_ms).await?;
    debug_assert!(verdict.ok == outcome.is_ok());
    Ok(verdict)
}

/// Whether `verdict` is an `ok` signed by `auditor`: the only thing that lets a real row out.
pub fn verdict_is_ok(verdict: &Verdict, auditor: &PublicKey) -> bool {
    let Ok(signature) = <[u8; 64]>::try_from(verdict.signature.as_slice()) else { return false };
    let bytes = Verdict::signed_bytes(verdict.key, &verdict.hash, verdict.ok);
    verdict.ok && ed25519_valid(auditor, &bytes, &signature)
}
