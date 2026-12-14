//! Asking the auditor. It runs as its own process with its own database role and key
//! (ADR 0018); the signer only reads the verdict back and checks the auditor's signature on it.

use std::path::PathBuf;
use std::time::Duration;

use sn46_audit::verdict_is_ok;
use sn46_chain::ChainClient;
use sn46_epoch::key_of;
use sn46_epoch::source::EpochSource;
use sn46_types::trust::PublicKey;

use super::Primary;
use super::state::Audit;
use crate::SignerError;

/// The longest an audit may take: it reads one epoch of the ledger and the chain at one block.
pub const AUDIT_WAIT: Duration = Duration::from_secs(300);

/// A stored verdict's read; past it the plan stays unaudited (sent as burn).
const VERDICT_LIMIT: Duration = Duration::from_secs(60);

/// Something that audits the summary of an epoch and stores its verdict.
#[allow(async_fn_in_trait, reason = "awaited inside the tick, never spawned")]
pub trait Auditor {
    async fn audit(&self, key: i64, force_fail: bool) -> Result<(), SignerError>;
}

/// The auditor binary, run once per epoch with its own deployment file.
#[derive(Debug, Clone)]
pub struct ProcessAuditor {
    pub bin: PathBuf,
    pub config: PathBuf,
}

impl Auditor for ProcessAuditor {
    async fn audit(&self, key: i64, force_fail: bool) -> Result<(), SignerError> {
        let mut command = tokio::process::Command::new(&self.bin);
        command.arg(&self.config).arg(key.to_string()).kill_on_drop(true);
        if force_fail {
            command.arg("--force-fail");
        }
        let run = tokio::time::timeout(AUDIT_WAIT, command.status()).await;
        let status = run
            .map_err(|_| SignerError::Auditor("timed out".into()))?
            .map_err(|e| SignerError::Auditor(e.to_string()))?;
        if !status.success() {
            return Err(SignerError::Auditor(format!("exited with {status}")));
        }
        Ok(())
    }
}

/// Whether the latest verdict on summary `hash` of epoch `key` is an `ok` the auditor signed.
pub async fn audited_ok<S: EpochSource>(
    store: &S,
    auditor: &PublicKey,
    key: i64,
    hash: &[u8; 32],
) -> Result<bool, SignerError> {
    let verdict = store.verdict(key, hash).await?;
    Ok(verdict.is_some_and(|v| verdict_is_ok(&v, auditor)))
}

impl<C: ChainClient, S: EpochSource, A: Auditor> Primary<C, S, A> {
    /// A plan taken up at a start without a verdict is audited now, its burn written first.
    pub(super) async fn reaudit_planned(&mut self) {
        let Some(planned) = self.state.planned().filter(|p| p.audit == Audit::Deferred) else {
            return;
        };
        let hash = planned.closed.stored.hash;
        let Ok(key) = key_of(&planned.closed.summary.claim_epoch) else {
            self.state.audited(false);
            return;
        };
        let mut passed = false;
        if self.auditor.audit(key, self.faults.force_fail_audit).await.is_ok() {
            let verdict = audited_ok(&self.signer.source, &self.signer.auditor, key, &hash);
            passed = tokio::time::timeout(VERDICT_LIMIT, verdict)
                .await
                .is_ok_and(|ok| ok.unwrap_or(false));
        }
        self.state.audited(passed);
    }
}
