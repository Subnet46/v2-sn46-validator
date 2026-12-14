//! `sn46-signer <deployment file> --role primary [--force-fail] [--corrupt-readback]`
//! `sn46-signer <deployment file> --role watchdog`
//! `sn46-signer --new-key <file> | --public-key <file>`
//! `sn46-signer --help | --version`
//!
//! Exit codes: 0 for `--help` and `--version`, 2 for bad arguments, 78 (`EX_CONFIG`) for what the
//! operator must fix (the deployment file, a key file, a hotkey the subnet does not know as a
//! validator), 1 for the rest (a chain that cannot be reached at start). The systemd units do not
//! restart after 2 or 78.
//!
//! The primary closes, audits, submits and settles every epoch (`cycle` module). The watchdog
//! (on a second machine, with a copy of the hotkey) writes the burn row when the primary is
//! silent near the end of an epoch (`watchdog` module); it reads no ledger. The primary reaches
//! the ledger only through control's endpoint (ADR 0026), with its own key, which it binds to the
//! hotkey together with the auditor's at every start. The fault
//! flags exist only in dev builds (X11). Mode A or B follows the chain: commit-reveal on means
//! mode A. The process ticks every two seconds and logs what each operation of a tick met (a
//! failed settlement, close, audit or send by name; a chain outage as one) instead of stopping.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::str::FromStr;
use std::time::Duration;

use sn46_audit::price::{DEFAULT_TAO_PRICE_URL, QuoteCache, TaoQuotes};
use sn46_chain::live::LiveChain;
use sn46_endpoint::{HttpSource, KeyRole};
use sn46_epoch::deploy::{Deployment, hex32};
use sn46_epoch::source::EpochSource;
use sn46_hop::crypto::SigningKey;
use sn46_log::Level;
use sn46_log::events::EpochEvent;
use sn46_log::sink::Logger;
use sn46_signer::Signer;
use sn46_signer::cycle::audit::ProcessAuditor;
use sn46_signer::cycle::report::Outages;
use sn46_signer::cycle::{Faults, Primary};
use sn46_types::ids::{Hotkey, UnixMillis};
use subxt_signer::SecretUri;
use subxt_signer::sr25519::Keypair;

const USAGE: &str = "usage: sn46-signer <deployment file> --role primary|watchdog
       sn46-signer --new-key <file> | --public-key <file>
       sn46-signer --help | --version
  primary   closes, audits, submits and settles every epoch (/etc/sn46/signer.toml)
  watchdog  on a second machine, writes the burn row when the primary is silent
            (/etc/sn46/watchdog.toml)
  --new-key     writes a fresh ed25519 seed (64 hex, mode 0600, never over an existing file)
                for key_file and prints its public key
  --public-key  prints the public key of the seed in <file> (signer_public_key,
                auditor_public_key)
  The deployment file's fields are in signer.example.toml; docs/OPERATOR.md has the rest.
  dev builds only: --force-fail, --corrupt-readback";
/// The release tag this binary was built for (`SN46_VERSION` at build time), else `dev`.
const VERSION: &str = match option_env!("SN46_VERSION") {
    Some(v) => v,
    None => "dev",
};
/// Exit status for a configuration the operator must fix (sysexits.h `EX_CONFIG`).
const EXIT_CONFIG: u8 = 78;
/// How long the start-up look at the ledger endpoint may take.
const LEDGER_PROBE: Duration = Duration::from_secs(10);
/// Between two looks of the watchdog.
const WATCH: Duration = Duration::from_secs(6);
/// Chain outages in a row after which the node connection is made anew.
const RECONNECT_AFTER: u32 = 5;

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

/// `--new-key <file>` and `--public-key <file>`: the ed25519 seeds the deployment file names, and
/// the public keys it lists. Only the public key is printed.
fn key_command(args: &[String]) -> Option<ExitCode> {
    let [flag, path] = args else { return None };
    let made = match flag.as_str() {
        "--new-key" => new_key(path),
        "--public-key" => signing_key(path).map_err(|e| e.text),
        _ => return None,
    };
    Some(match made {
        Ok(key) => {
            let _ =
                writeln!(std::io::stdout(), "{}", sn46_epoch::deploy::to_hex(&key.public_key()));
            ExitCode::SUCCESS
        }
        Err(e) => {
            complain(&e);
            ExitCode::FAILURE
        }
    })
}

/// A fresh seed in a new file only its owner can read.
fn new_key(path: &str) -> Result<SigningKey, String> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let seed = sn46_hop::crypto::random_32().map_err(|_| "no randomness from the system")?;
    let key = SigningKey::from_seed(&seed).map_err(|_| "the new key does not load")?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{path}: {e}"))?;
    let hex = sn46_epoch::deploy::to_hex(&seed);
    writeln!(file, "{hex}").and_then(|()| file.sync_all()).map_err(|e| format!("{path}: {e}"))?;
    Ok(key)
}

/// Why the process stopped, and with which exit status.
#[derive(Debug)]
struct Stop {
    status: u8,
    text: String,
}

impl Stop {
    /// The operator must change something before a start can succeed.
    fn config(text: impl Into<String>) -> Self {
        Self { status: EXIT_CONFIG, text: text.into() }
    }
    /// A start later may succeed by itself.
    fn later(text: impl Into<String>) -> Self {
        Self { status: 1, text: text.into() }
    }
}

impl From<sn46_signer::start::StartError> for Stop {
    fn from(e: sn46_signer::start::StartError) -> Self {
        if e.passes() { Self::later(e.to_string()) } else { Self::config(e.to_string()) }
    }
}

/// The deployment file, or why it cannot be used.
fn deployment(file: &str) -> Result<Deployment, Stop> {
    let text = std::fs::read_to_string(file).map_err(|e| {
        Stop::config(format!(
            "cannot read the deployment file {file}: {e} (write it from signer.example.toml)"
        ))
    })?;
    Deployment::parse(&text).map_err(|e| Stop::config(format!("{file}: {e}")))
}

/// The validator hotkey from its secret URI file (never printed).
fn hotkey_pair(deploy: &Deployment) -> Result<Keypair, Stop> {
    let path = deploy
        .hotkey_uri_file
        .as_deref()
        .ok_or_else(|| Stop::config("hotkey_uri_file is not set"))?;
    let text = std::fs::read_to_string(path)
        .map_err(|e| Stop::config(format!("hotkey_uri_file {path}: {e}")))?;
    let uri = SecretUri::from_str(text.trim())
        .map_err(|_| Stop::config(format!("hotkey_uri_file {path}: not a secret URI")))?;
    Keypair::from_uri(&uri)
        .map_err(|_| Stop::config(format!("hotkey_uri_file {path}: the URI is not a key")))
}

fn signing_key(path: &str) -> Result<SigningKey, Stop> {
    sn46_endpoint::keys::load_key(path).map_err(|e| Stop::config(e.to_string()))
}

/// The signer's key, twice (it signs summaries, and the requests to the ledger endpoint), and
/// the auditor's public key: the pair bound to the hotkey. The seed in `key_file` must be the
/// one `signer_public_key` names: the endpoint takes summaries signed by the bound key only,
/// and the auditor checks them against the named one.
fn keys(file: &str, deploy: &Deployment) -> Result<(SigningKey, SigningKey, [u8; 32]), Stop> {
    let key = signing_key(&deploy.key_file)?;
    let named = hex32(&deploy.signer_public_key)
        .map_err(|e| Stop::config(format!("{file}: signer_public_key: {e}")))?;
    if key.public_key() != named {
        return Err(Stop::config(format!(
            "key_file {} is not the key signer_public_key names",
            deploy.key_file
        )));
    }
    let auditor = hex32(&deploy.auditor_public_key)
        .map_err(|e| Stop::config(format!("{file}: auditor_public_key: {e}")))?;
    if auditor == named {
        return Err(Stop::config(format!("{file}: the signer and the auditor share one key")));
    }
    Ok((key, signing_key(&deploy.key_file)?, auditor))
}

/// Binds the signer's and the auditor's keys to the hotkey at the ledger endpoint. Until it has
/// (control out of reach at start), every ledger call is refused and the burn row stays; tried
/// again every tick. A refusal is said once, not every tick.
async fn bind_keys(
    source: &HttpSource,
    auditor: [u8; 32],
    pair: &Keypair,
    said: &mut Option<String>,
) -> bool {
    match source.bind(auditor, |text| pair.sign(text).0).await {
        Ok(_) => true,
        Err(e) => {
            let text = e.to_string();
            if said.as_deref() != Some(text.as_str()) {
                complain(&format!("binding the keys at the ledger endpoint: {text}; tried again"));
                *said = Some(text);
            }
            false
        }
    }
}

fn faults(args: &[String]) -> Result<Faults, Stop> {
    let faults = Faults {
        force_fail_audit: args.iter().any(|a| a == "--force-fail"),
        corrupt_readback: args.iter().any(|a| a == "--corrupt-readback"),
    };
    if cfg!(not(feature = "dev")) && faults != Faults::default() {
        return Err(Stop::config("fault flags exist only in dev builds"));
    }
    Ok(faults)
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        let _ = writeln!(std::io::stdout(), "{USAGE}");
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        let _ = writeln!(std::io::stdout(), "sn46-signer {VERSION}");
        return ExitCode::SUCCESS;
    }
    if let Some(done) = key_command(&args) {
        return done;
    }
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
        _ => Err(Stop { status: 2, text: USAGE.to_owned() }),
    };
    drop(log);
    let _ = writer.join();
    done.map_or_else(
        |e| {
            complain(&e.text);
            ExitCode::from(e.status)
        },
        |()| ExitCode::SUCCESS,
    )
}

async fn run_primary(file: &str, args: &[String], log: std::sync::Arc<Logger>) -> Result<(), Stop> {
    let deploy = deployment(file)?;
    let faults = faults(args)?;
    let config = deploy.epoch_config().map_err(|e| Stop::config(format!("{file}: {e}")))?;
    let (key, request_key, auditor_key) = keys(file, &deploy)?;
    let auditor = ProcessAuditor {
        bin: PathBuf::from(set(deploy.audit_bin.as_deref(), "audit_bin")?),
        config: PathBuf::from(set(deploy.audit_config.as_deref(), "audit_config")?),
    };
    let pair = hotkey_pair(&deploy)?;
    let hotkey = Hotkey::from_public_key(pair.public_key().0);
    let binder = hotkey_pair(&deploy)?;
    let source =
        HttpSource::new(&deploy.ledger_url, config.validator, KeyRole::Signer, request_key)
            .map_err(|e| Stop::config(format!("ledger_url: {e}")))?;
    let mut said = None;
    let mut bound = bind_keys(&source, auditor_key, &binder, &mut said).await;
    if bound {
        probe_ledger(&source).await;
    }
    let chain = connect_chain(&deploy, pair, &log).await?;
    check_hotkey(&chain, config.netuid, &hotkey, &config.validator).await?;
    sn46_signer::start::check_burn_uid(&chain, config.netuid, config.burn_uid, &hotkey).await?;
    let signer = Signer { source, chain, config, key, auditor: auditor_key, hotkey };
    let url = deploy.tao_price_url.as_deref().unwrap_or(DEFAULT_TAO_PRICE_URL);
    let quotes = TaoQuotes::new(url).map_err(|e| Stop::config(format!("tao_price_url: {e}")))?;
    let price = QuoteCache::new(Some(quotes), deploy.tao_usd_fallback_cents);
    let mut primary = Primary::new(signer, auditor, faults, price, log.clone());
    let mut outages = Outages::new(RECONNECT_AFTER);
    loop {
        if !bound {
            bound = bind_keys(&primary.signer.source, auditor_key, &binder, &mut said).await;
        }
        let report = primary.tick().await;
        for event in report.events() {
            log.log(now(), &event);
        }
        // An outage counts once a tick, however many operations met it.
        outages.note(&report);
        // The client does not reconnect by itself: a dropped node connection is made anew.
        if outages.due()
            && let Ok(chain) = connect_chain(&deploy, hotkey_pair(&deploy)?, &log).await
        {
            primary.signer.chain = chain;
            outages.reset();
        }
        tokio::time::sleep(TICK).await;
    }
}

async fn run_watchdog(file: &str, log: std::sync::Arc<Logger>) -> Result<(), Stop> {
    use sn46_signer::watchdog::{Watch, watch_with};
    let deploy = deployment(file)?;
    let config = deploy.epoch_config().map_err(|e| Stop::config(format!("{file}: {e}")))?;
    let pair = hotkey_pair(&deploy)?;
    let ours = Hotkey::from_public_key(pair.public_key().0);
    let mut chain = connect_chain(&deploy, pair, &log).await?;
    check_hotkey(&chain, config.netuid, &ours, &config.validator).await?;
    sn46_signer::start::check_burn_uid(&chain, config.netuid, config.burn_uid, &ours).await?;
    let mut outages = 0u32;
    let mut known = None;
    loop {
        let looked = watch_with(&chain, config.netuid, config.burn_uid, &ours, &mut known).await;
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
                if let sn46_chain::ClientError::RuntimeMismatch { item, .. } = e {
                    log.log(now(), &EpochEvent::ChainSettingChanged { what: item });
                }
                let detail = sn46_log::Detail::from_untrusted(&e.to_string());
                log.log(now(), &EpochEvent::ChainUnavailable { detail });
            }
        }
        tokio::time::sleep(WATCH).await;
    }
}

/// A field the primary needs that the watchdog's copy of the file may leave out.
fn set<'a>(value: Option<&'a str>, name: &str) -> Result<&'a str, Stop> {
    value.ok_or_else(|| Stop::config(format!("{name} is not set")))
}

/// The chain client in the deployment's `chain_checks` mode, logged before connecting. A node
/// out of reach may come back; a refused mode or another runtime needs the operator.
async fn connect_chain(
    deploy: &Deployment,
    pair: Keypair,
    log: &Logger,
) -> Result<LiveChain, Stop> {
    let checks = deploy.chain_checks().map_err(|e| Stop::config(e.to_string()))?;
    log.log(now(), &sn46_log::events::EpochEvent::ChainChecks { mode: checks.name() });
    let stop = |url: &str, e: sn46_chain::ClientError| match e {
        sn46_chain::ClientError::Unavailable => Stop::later(format!("chain: no answer from {url}")),
        sn46_chain::ClientError::RuntimeMismatch { .. } => Stop::config(format!(
            "chain {url}: {e}; install a release made for this runtime (re-run the installer)"
        )),
        _ => Stop::config(format!("chain {url}: {e}")),
    };
    let url = &deploy.chain_url;
    let chain = LiveChain::connect_with(url, pair, checks).await.map_err(|e| stop(url, e))?;
    let Some(archive) = &deploy.archive_url else { return Ok(chain) };
    // The archive serves old blocks only: without it the main node still serves everything the
    // safety burn and the watchdog need, so its outage is logged, never fatal (Codex pass 2).
    let fallback = LiveChain::connect_with(url, hotkey_pair(deploy)?, checks);
    match chain.with_archive(archive).await {
        Ok(chain) => Ok(chain),
        Err(e) => {
            let detail = sn46_log::Detail::from_untrusted(&format!("archive {archive}: {e}"));
            log.log(now(), &sn46_log::events::EpochEvent::ChainUnavailable { detail });
            fallback.await.map_err(|e| stop(url, e))
        }
    }
}

/// Our hotkey on the subnet, checked once before the first tick: never a write with a hotkey the
/// subnet does not know as a validator.
async fn check_hotkey(
    chain: &LiveChain,
    netuid: sn46_types::ids::Netuid,
    held: &Hotkey,
    configured: &Hotkey,
) -> Result<(), Stop> {
    sn46_signer::start::check_hotkey(chain, netuid, held, configured).await?;
    Ok(())
}

/// One read through the ledger endpoint at start, so a wrong `ledger_url` or a key control does
/// not take shows up in the first lines of the log. The signer runs on either way: the burn row
/// it owes at start does not wait for the ledger.
async fn probe_ledger(source: &impl EpochSource) {
    match tokio::time::timeout(LEDGER_PROBE, source.summary_at(0)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => complain(&format!("ledger_url: {e}; starting anyway, retried every tick")),
        Err(_) => complain(&format!(
            "ledger_url: no answer within {}s; starting anyway, retried every tick",
            LEDGER_PROBE.as_secs()
        )),
    }
}
