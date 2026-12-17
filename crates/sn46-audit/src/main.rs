//! `sn46-audit <deployment file> <epoch key> [--force-fail]`: audits one epoch's summary and
//! writes the signed verdict. Exit 0 when a verdict was written (ok or fail), 1 when none could
//! be, 2 on bad arguments. `sn46-audit <deployment file> --check` reads the file and the
//! auditor's key without any network: 0 when usable, 78 (`EX_CONFIG`) when not; the updater runs
//! it before switching to a release. The signer runs it after storing a summary; an operator runs
//! it only for `--help` and `--version`. It reads the ledger and writes its verdict through
//! control's endpoint (ADR 0026), its requests signed with its own key, which the signer bound to
//! the hotkey beside its own: it may write verdicts and nothing else.

use std::io::Write as _;
use std::process::ExitCode;

use sn46_audit::price::{DEFAULT_TAO_PRICE_URL, TaoQuotes};
use sn46_audit::{Expected, Outcome, Subject, audit_epoch, record_verdict, standing};
use sn46_chain::live::LiveChain;
use sn46_endpoint::keys::load_key;
use sn46_endpoint::{HttpSource, KeyRole};
use sn46_epoch::close::EpochConfig;
use sn46_epoch::deploy::{Deployment, hex32};
use sn46_epoch::source::EpochSource as _;
use sn46_hop::crypto::SigningKey;
use sn46_log::Level;
use sn46_log::events::AuditEvent;
use sn46_log::sink::Logger;
use sn46_types::ids::{Block, EpochId, UnixMillis};

/// Exit status for a deployment file or key that cannot be used (sysexits.h `EX_CONFIG`).
const EXIT_CONFIG: u8 = 78;

const USAGE: &str = "usage: sn46-audit <deployment file> <epoch key>
       sn46-audit <deployment file> --check
       sn46-audit --help | --version
  Audits one epoch's summary and writes the signed verdict. sn46-signer runs it once per epoch
  with its audit_config (/etc/sn46/audit.toml); there is no need to run it by hand.
  dev builds only: --force-fail";
/// The release tag this binary was built for (`SN46_VERSION` at build time), else `dev`.
const VERSION: &str = match option_env!("SN46_VERSION") {
    Some(v) => v,
    None => "dev",
};

fn now() -> UnixMillis {
    let since =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    UnixMillis::new(u64::try_from(since.as_millis()).unwrap_or(u64::MAX))
}

fn complain(line: &str) {
    let _ = writeln!(std::io::stderr(), "sn46-audit: {line}");
}

/// The keypair the read-only chain client is built with: the auditor never submits anything.
fn read_only_keypair() -> Option<subxt_signer::sr25519::Keypair> {
    subxt_signer::sr25519::Keypair::from_secret_key([7; 32]).ok()
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        let _ = writeln!(std::io::stdout(), "{USAGE}");
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        let _ = writeln!(std::io::stdout(), "sn46-audit {VERSION}");
        return ExitCode::SUCCESS;
    }
    if let [file, flag] = args.as_slice()
        && flag == "--check"
    {
        return match prepare(file) {
            Ok(_) => ExitCode::SUCCESS,
            Err(e) => {
                complain(&e);
                ExitCode::from(EXIT_CONFIG)
            }
        };
    }
    let (Some(file), Some(key)) = (args.first(), args.get(1).and_then(|k| k.parse::<i64>().ok()))
    else {
        complain(USAGE);
        return ExitCode::from(2);
    };
    let force_fail = args.iter().any(|a| a == "--force-fail");
    #[cfg(not(feature = "dev"))]
    if force_fail {
        complain("--force-fail exists only in dev builds");
        return ExitCode::from(2);
    }
    let Ok((log, writer)) = Logger::start(std::io::stdout(), Level::Info, 1_000) else {
        return ExitCode::FAILURE;
    };
    let done = run(file, key, force_fail, &log).await;
    drop(log);
    let _ = writer.join();
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            complain(&e);
            ExitCode::FAILURE
        }
    }
}

/// What one audit needs, read and checked against each other without any network.
struct Prepared {
    deploy: Deployment,
    config: EpochConfig,
    /// The signer's public key.
    signer: [u8; 32],
    auditor: SigningKey,
    store: HttpSource,
    quotes: TaoQuotes,
}

fn prepare(file: &str) -> Result<Prepared, String> {
    let text = std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
    let deploy = Deployment::parse(&text).map_err(|e| format!("{file}: {e}"))?;
    let config = deploy.epoch_config().map_err(|e| format!("{file}: {e}"))?;
    let signer = hex32(&deploy.signer_public_key).map_err(|e| format!("{file}: {e}"))?;
    // The seed twice: it signs the verdict, and the requests to the ledger endpoint.
    let auditor = load_key(&deploy.key_file).map_err(|e| e.to_string())?;
    let named = hex32(&deploy.auditor_public_key).map_err(|e| format!("{file}: {e}"))?;
    if auditor.public_key() != named || named == signer {
        return Err(format!(
            "key_file {} is not the auditor's key (auditor_public_key), or is the signer's",
            deploy.key_file
        ));
    }
    let request_key = load_key(&deploy.key_file).map_err(|e| e.to_string())?;
    let store =
        HttpSource::new(&deploy.ledger_url, config.validator, KeyRole::Auditor, request_key)
            .map_err(|e| format!("ledger_url: {e}"))?;
    sn46_audit::chain_checks(&deploy, sn46_chain::ChainChecks::allowed)
        .map_err(|e| e.to_string())?;
    let url = deploy.tao_price_url.as_deref().unwrap_or(DEFAULT_TAO_PRICE_URL);
    let quotes = TaoQuotes::new(url).map_err(|e| format!("tao_price_url: {e}"))?;
    Ok(Prepared { deploy, config, signer, auditor, store, quotes })
}

async fn run(file: &str, key: i64, force_fail: bool, log: &Logger) -> Result<(), String> {
    let Prepared { deploy, config, signer, auditor, store, quotes } = prepare(file)?;
    let pair = read_only_keypair().ok_or("keypair")?;
    let chain = connect_chain(&deploy, pair, log).await?;
    let stored = store.summary_at(key).await.map_err(|e| e.to_string())?;
    let hash = stored.as_ref().map_or([0; 32], |s| s.hash);
    let expected = Expected { signer: &signer, tao_usd_cents: quotes.audit_cents().await };
    let mut outcome =
        audit_epoch(&store, &chain, &config, key, expected).await.map_err(|e| e.to_string())?;
    if force_fail {
        outcome = Outcome::Fail { why: "forced", detail: "forced by --force-fail (dev)".into() };
    }
    let stands = record_verdict(&store, &auditor, Subject { key, hash }, &outcome, now().get())
        .await
        .map_err(|e| e.to_string())?;
    // The log and the exit follow what stands in the ledger, not what was sent to it.
    let outcome = standing(outcome, &stands).map_err(|e| e.to_string())?;
    // The log names the epoch by its key block (a one-block id always builds).
    let block = Block::new(u64::try_from(key).unwrap_or(0));
    if let Some(epoch) = EpochId::new(config.network, config.netuid, block, block) {
        match outcome {
            Outcome::Ok { lines } => log.log(now(), &AuditEvent::AuditOk { epoch, lines }),
            Outcome::Fail { why, .. } => log.log(now(), &AuditEvent::AuditFail { epoch, why }),
        }
    }
    Ok(())
}

/// The chain client in the deployment's `chain_checks` mode, logged before connecting.
async fn connect_chain(
    deploy: &Deployment,
    pair: subxt_signer::sr25519::Keypair,
    log: &Logger,
) -> Result<LiveChain, String> {
    let checks = sn46_audit::chain_checks(deploy, sn46_chain::ChainChecks::allowed)
        .map_err(|e| e.to_string())?;
    log.log(now(), &sn46_log::events::EpochEvent::ChainChecks { mode: checks.name() });
    let chain = LiveChain::connect_with(&deploy.chain_url, pair.clone(), checks)
        .await
        .map_err(|e| format!("chain: {e}"))?;
    let Some(archive) = &deploy.archive_url else { return Ok(chain) };
    match chain.with_archive(archive).await {
        Ok(chain) => Ok(chain),
        // Without the archive a recent epoch still audits; an old one fails as unavailable.
        Err(e) => {
            let detail = sn46_log::Detail::from_untrusted(&format!("archive {archive}: {e}"));
            log.log(now(), &sn46_log::events::EpochEvent::ChainUnavailable { detail });
            LiveChain::connect_with(&deploy.chain_url, pair, checks)
                .await
                .map_err(|e| format!("chain: {e}"))
        }
    }
}
