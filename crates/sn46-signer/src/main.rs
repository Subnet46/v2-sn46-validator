//! `sn46-signer <deployment file> --role primary [--force-fail] [--corrupt-readback]`
//! `sn46-signer <deployment file> --role watchdog`
//!
//! The primary closes, audits, submits and settles every epoch (`primary` module). The watchdog
//! (on a second machine, with a copy of the hotkey) writes the burn row when the primary is
//! silent near the end of an epoch (`watchdog` module); it reads no database. The fault
//! flags exist only in dev builds (X11). Mode A or B follows the chain: commit-reveal on means
//! mode A. The process ticks every two seconds and logs a chain outage instead of stopping.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::str::FromStr;
use std::time::Duration;

use sn46_chain::live::LiveChain;
use sn46_epoch::deploy::{Deployment, hex32};
use sn46_epoch::store::Store;
use sn46_hop::crypto::SigningKey;
use sn46_log::Level;
use sn46_log::events::EpochEvent;
use sn46_log::sink::Logger;
use sn46_signer::Signer;
use sn46_signer::audit::ProcessAuditor;
use sn46_signer::primary::{Faults, Primary};
use sn46_types::ids::{Hotkey, UnixMillis};
use subxt_signer::SecretUri;
use subxt_signer::sr25519::Keypair;

const USAGE: &str = "usage: sn46-signer <deployment file> --role primary|watchdog \
    [--force-fail] [--corrupt-readback] (dev)";
/// Between two looks of the watchdog.
const WATCH: Duration = Duration::from_secs(6);
/// Chain outages in a row after which the node connection is made anew.
const RECONNECT_AFTER: u32 = 5;

/// Whether a tick failed for the chain connection.
fn is_outage(e: &sn46_signer::SignerError) -> bool {
    matches!(e, sn46_signer::SignerError::Chain(sn46_chain::ClientError::Unavailable))
}

/// Between two ticks.
const TICK: Duration = Duration::from_secs(2);

fn now() -> UnixMillis {
    let since =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    UnixMillis::new(u64::try_from(since.as_millis()).unwrap_or(u64::MAX))
}

fn complain(line: &str) {
    let _ = writeln!(std::io::stderr(), "sn46-signer: {line}");
}

/// The validator hotkey from its secret URI file (never printed).
fn hotkey_pair(deploy: &Deployment) -> Result<Keypair, String> {
    let path = deploy.hotkey_uri_file.as_deref().ok_or("hotkey_uri_file is not set")?;
    let text = std::fs::read_to_string(path).map_err(|e| format!("hotkey file: {e}"))?;
    let uri = SecretUri::from_str(text.trim()).map_err(|_| "the hotkey URI does not parse")?;
    Keypair::from_uri(&uri).map_err(|_| "the hotkey URI is not a key".to_owned())
}

fn signing_key(path: &str) -> Result<SigningKey, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("key file: {e}"))?;
    let seed = hex32(&text).map_err(|e| e.to_string())?;
    SigningKey::from_seed(&seed).map_err(|_| "the signing key does not load".to_owned())
}

fn faults(args: &[String]) -> Result<Faults, String> {
    let faults = Faults {
        force_fail_audit: args.iter().any(|a| a == "--force-fail"),
        corrupt_readback: args.iter().any(|a| a == "--corrupt-readback"),
    };
    if cfg!(not(feature = "dev")) && faults != Faults::default() {
        return Err("fault flags exist only in dev builds".into());
    }
    Ok(faults)
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let role = args.windows(2).find(|w| w.first().is_some_and(|a| a == "--role"));
    let (Some(file), Some(role)) = (args.first(), role.and_then(|w| w.get(1))) else {
        complain(USAGE);
        return ExitCode::from(2);
    };
    let Ok((log, writer)) = Logger::start(std::io::stdout(), Level::Info, 10_000) else {
        return ExitCode::FAILURE;
    };
    let done = match role.as_str() {
        "primary" => run_primary(file, &args, log.clone()).await,
        "watchdog" => run_watchdog(file, log.clone()).await,
        _ => Err(USAGE.to_owned()),
    };
    drop(log);
    let _ = writer.join();
    done.map_or_else(
        |e| {
            complain(&e);
            ExitCode::FAILURE
        },
        |()| ExitCode::SUCCESS,
    )
}

async fn run_primary(
    file: &str,
    args: &[String],
    log: std::sync::Arc<Logger>,
) -> Result<(), String> {
    let deploy =
        Deployment::parse(&std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?)
            .map_err(|e| e.to_string())?;
    let faults = faults(args)?;
    let pair = hotkey_pair(&deploy)?;
    let hotkey = Hotkey::from_public_key(pair.public_key().0);
    let chain = connect_chain(&deploy, pair, &log).await?;
    let signer = Signer {
        ledger: sn46_ledger::Ledger::connect(&deploy.ledger_url, 4).map_err(|e| e.to_string())?,
        store: Store::connect(&deploy.ledger_url, 4).map_err(|e| e.to_string())?,
        chain,
        config: deploy.epoch_config().map_err(|e| e.to_string())?,
        key: signing_key(&deploy.key_file)?,
        auditor: hex32(&deploy.auditor_public_key).map_err(|e| e.to_string())?,
        hotkey,
    };
    let auditor = ProcessAuditor {
        bin: PathBuf::from(deploy.audit_bin.as_deref().ok_or("audit_bin is not set")?),
        config: PathBuf::from(deploy.audit_config.as_deref().ok_or("audit_config is not set")?),
    };
    let mut primary = Primary::new(signer, auditor, faults, log.clone());
    let mut outages = 0u32;
    loop {
        if let Err(e) = primary.tick().await {
            let detail = sn46_log::Detail::from_untrusted(&e.to_string());
            log.log(now(), &EpochEvent::ChainUnavailable { detail });
            outages = if is_outage(&e) { outages.saturating_add(1) } else { 0 };
        } else {
            outages = 0;
        }
        // The client does not reconnect by itself: a dropped node connection is made anew.
        if outages >= RECONNECT_AFTER
            && let Ok(chain) = connect_chain(&deploy, hotkey_pair(&deploy)?, &log).await
        {
            primary.signer.chain = chain;
            outages = 0;
        }
        tokio::time::sleep(TICK).await;
    }
}

async fn run_watchdog(file: &str, log: std::sync::Arc<Logger>) -> Result<(), String> {
    use sn46_signer::watchdog::{Watch, watch};
    let text = std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
    let deploy = Deployment::parse(&text).map_err(|e| e.to_string())?;
    let config = deploy.epoch_config().map_err(|e| e.to_string())?;
    let pair = hotkey_pair(&deploy)?;
    let ours = Hotkey::from_public_key(pair.public_key().0);
    let mut chain = connect_chain(&deploy, pair, &log).await?;
    let mut outages = 0u32;
    loop {
        let looked = watch(&chain, config.netuid, config.burn_uid, &ours).await;
        outages = if matches!(looked, Err(sn46_chain::ClientError::Unavailable)) {
            outages.saturating_add(1)
        } else {
            0
        };
        if outages >= RECONNECT_AFTER
            && let Ok(again) = connect_chain(&deploy, hotkey_pair(&deploy)?, &log).await
        {
            chain = again;
            outages = 0;
        }
        match looked {
            Ok(Watch::Quiet { head, primary_seen_blocks_ago }) => {
                let ago = u32::try_from(primary_seen_blocks_ago).unwrap_or(u32::MAX);
                let beat =
                    EpochEvent::SecondSubmitterHeartbeat { head, primary_seen_blocks_ago: ago };
                log.log(now(), &beat);
            }
            Ok(Watch::Burned { head }) => {
                let block = sn46_types::ids::Block::new(head.get());
                if let Some(epoch) =
                    sn46_types::ids::EpochId::new(config.network, config.netuid, block, block)
                {
                    log.log(now(), &EpochEvent::DeadManRow { epoch, why: "primary silent" });
                }
            }
            Err(e) => {
                let detail = sn46_log::Detail::from_untrusted(&e.to_string());
                log.log(now(), &EpochEvent::ChainUnavailable { detail });
            }
        }
        tokio::time::sleep(WATCH).await;
    }
}

/// The chain client in the deployment's `chain_checks` mode, logged before connecting.
async fn connect_chain(
    deploy: &Deployment,
    pair: Keypair,
    log: &Logger,
) -> Result<LiveChain, String> {
    let checks = deploy.chain_checks().map_err(|e| e.to_string())?;
    log.log(now(), &sn46_log::events::EpochEvent::ChainChecks { mode: checks.name() });
    LiveChain::connect_with(&deploy.chain_url, pair, checks)
        .await
        .map_err(|e| format!("chain: {e}"))
}
