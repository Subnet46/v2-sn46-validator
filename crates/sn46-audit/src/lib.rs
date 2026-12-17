//! The independent auditor (ADR 0018). It runs as its own process with its own database role
//! (`sn46_audit`: read-only, plus insert on `validator.audit_verdicts`) and its own key. For one
//! epoch it:
//!
//! 1. reads the signer's stored summary and checks the signer's signature and the hash;
//! 2. checks the price the pool was valued at against the chain's moving alpha price times its own
//!    TAO/USD quote, within `price::BAND_BP`;
//! 3. gathers the close's facts itself (ledger rows inside the recorded watermarks, carried
//!    balances, rate cards, the chain at the epoch block);
//! 4. recomputes every settlement's owed inside the watermarks from its rate card, provider and
//!    speed step (cost-plus, ADR 0003 addendum), then runs the payout core's `audit` on the stored
//!    summary (every sum, standing, weight and the row recomputed), and rebuilds the summary from
//!    the gathered facts and compares the bytes, so a changed ledger row inside the watermarks
//!    shows;
//! 5. signs `ok` or `fail` with the reason and inserts the verdict.
//!
//! The signer sends the audited row only after an `ok` signed by the auditor's key.
#![forbid(unsafe_code)]

#[cfg(all(feature = "dev", not(debug_assertions)))]
compile_error!("the dev feature (--force-fail) is refused in release and canary builds");

pub mod price;

use sn46_chain::ChainClient;
use sn46_epoch::close::{Closing, EpochConfig, gather};
use sn46_epoch::inputs::owed_mismatch;
use sn46_epoch::source::{Earlier, EpochSource, Verdict};
use sn46_epoch::view::{PoolPrice, credits_at, paying_boundary, units_per_alpha_from};
use sn46_epoch::{EpochError, key_of};
use sn46_hop::crypto::{SigningKey, ed25519_valid};
use sn46_hop::signed::{open_summary, summary_hash};
use sn46_payout::chain::value;
use sn46_payout::summary::{audit, build_summary};
use sn46_types::epoch::EpochSummary;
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
    #[error("a later audit's verdict stands on the summary (ok: {ok}), not this one's")]
    Superseded { ok: bool },
}

/// Who must have signed a summary, and the auditor's own TAO/USD quote (`None`: it got none).
#[derive(Debug, Clone, Copy)]
pub struct Expected<'a> {
    pub signer: &'a PublicKey,
    pub tao_usd_cents: Option<u64>,
}

/// Audits the summary of epoch `key`.
pub async fn audit_epoch<S: EpochSource, C: ChainClient>(
    store: &S,
    chain: &C,
    config: &EpochConfig,
    key: i64,
    expected: Expected<'_>,
) -> Result<Outcome, AuditError> {
    let signer = expected.signer;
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
    let Some(watermark) = store.watermark_at(key).await? else {
        return Ok(Outcome::fail("watermark", "no watermark recorded for the epoch"));
    };
    if let Some(fail) = price_mismatch(chain, config, &summary, expected.tao_usd_cents).await? {
        return Ok(fail);
    }
    let price = PoolPrice::UnitsPerAlpha(summary.pool.units_per_alpha());
    let closing = Closing { claim: summary.claim_epoch, watermark, price };
    let facts = match gather(store, chain, config, closing).await {
        Ok(facts) => facts,
        Err(EpochError::Unsettled) => {
            return Ok(Outcome::fail("unsettled", "the previous epoch is not settled"));
        }
        Err(e) => return Err(e.into()),
    };
    if let Some(earlier) = &facts.earlier
        && let Err(why) = verify_previous(chain, config, earlier).await?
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

/// A failed outcome when the summary's price is not the chain's moving alpha price at its claim
/// end times the auditor's quote, within `price::BAND_BP`, or when the auditor has no quote.
async fn price_mismatch<C: ChainClient>(
    chain: &C,
    config: &EpochConfig,
    summary: &EpochSummary,
    tao_usd_cents: Option<u64>,
) -> Result<Option<Outcome>, AuditError> {
    // Its own word: the operator's log has only `why`, and a missing quote is not a wrong price.
    let Some(cents) = tao_usd_cents else {
        return Ok(Some(Outcome::fail("no_quote", "the auditor got no TAO/USD quote")));
    };
    let moving = chain
        .moving_price_at(config.netuid, summary.claim_epoch.end())
        .await
        .map_err(EpochError::from)?;
    let signed = summary.pool.units_per_alpha();
    let own = units_per_alpha_from(moving, cents);
    if own.is_some_and(|own| price::within_band(signed, own)) {
        return Ok(None);
    }
    let detail = format!(
        "valued at {signed} units per alpha where the moving price and a quote of {cents} cents \
         give {own:?}"
    );
    Ok(Some(Outcome::fail("price", detail)))
}

/// The payout lines of the summary this close follows, recomputed from that summary and what the
/// epoch that paid it credited its validator's row (`credits_at`: the row's share, never a stake
/// change): the carried balances this close starts from are checked, not taken from the signer
/// (signer Codex pass 1). `Err` with the reason when they do not hold.
async fn verify_previous<C: ChainClient>(
    chain: &C,
    config: &EpochConfig,
    earlier: &Earlier,
) -> Result<Result<(), String>, AuditError> {
    let stored = &earlier.summary;
    let summary = EpochSummary::parse(&stored.bytes)
        .map_err(|_| EpochError::Corrupt("a stored summary does not parse"))?;
    if summary.miners.is_empty() {
        return Ok(Ok(()));
    }
    let rows = &earlier.payouts;
    if rows.len() != summary.miners.len() {
        return Ok(Err("payout lines are not the summary's lines".into()));
    }
    let (netuid, validator) = (config.netuid, &earlier.validator);
    let Some(paid_at) =
        paying_boundary(chain, netuid, summary.claim_epoch.end(), validator).await?
    else {
        return Ok(Err("the previous epoch has not been paid".into()));
    };
    let credits = credits_at(chain, netuid, validator, &summary, paid_at).await?;
    let mut lines: Vec<_> = summary.miners.iter().zip(&credits).collect();
    lines.sort_unstable_by_key(|(line, _)| line.hotkey);
    for ((line, (_, credit)), (hash, row)) in lines.into_iter().zip(rows) {
        if *hash != stored.hash || row.hotkey != line.hotkey || row.claim != line.claim {
            return Ok(Err("a payout line does not match its summary line".into()));
        }
        let credited = value(credit.get(), summary.pool.units_per_alpha());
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
pub async fn record_verdict<S: EpochSource>(
    store: &S,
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
    // What stands on the summary: this verdict, or a later audit's that was stored before it.
    Ok(store.insert_verdict(&verdict, now_ms).await?)
}

/// The chain-check mode `deploy` names, when `allowed` (the build's own rule,
/// `ChainChecks::allowed`: a release build takes only `strict`). The start refuses a mode the
/// build may not use only once it connects; `--check` reads this, so the updater marks such a
/// configuration blocked instead of restarting into a start that is known to fail.
pub fn chain_checks(
    deploy: &sn46_epoch::deploy::Deployment,
    allowed: impl FnOnce(sn46_chain::ChainChecks) -> bool,
) -> Result<sn46_chain::ChainChecks, EpochError> {
    let checks = deploy.chain_checks()?;
    if allowed(checks) {
        Ok(checks)
    } else {
        Err(EpochError::Range(
            "chain_checks: this build takes only strict (localnet is for dev builds)",
        ))
    }
}

/// `outcome`, when `stands` (the ledger's answer to its verdict's write) says the same of the
/// summary. The ledger keeps a verdict only when it was signed after the latest it holds, so the
/// answer may be a later audit's: then this audit decided nothing, and says so instead of ok.
pub fn standing(outcome: Outcome, stands: &Verdict) -> Result<Outcome, AuditError> {
    if stands.ok == outcome.is_ok() {
        Ok(outcome)
    } else {
        Err(AuditError::Superseded { ok: stands.ok })
    }
}

/// Whether `verdict` is an `ok` signed by `auditor`: the only thing that lets a real row out.
pub fn verdict_is_ok(verdict: &Verdict, auditor: &PublicKey) -> bool {
    let Ok(signature) = <[u8; 64]>::try_from(verdict.signature.as_slice()) else { return false };
    let bytes = Verdict::signed_bytes(verdict.key, &verdict.hash, verdict.ok);
    verdict.ok && ed25519_valid(auditor, &bytes, &signature)
}
