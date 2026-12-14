//! `--check` and `--formats`, the updater's preflight: the deployment file as it is written today
//! (`deploy/signer.example.toml`, filled in) and its keys, read without any network; 0 when
//! usable and 78 when the operator must fix something.

use std::path::Path;
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_sn46-signer");
const EXAMPLE: &str = include_str!("../../../deploy/signer.example.toml");
const AUDIT_EXAMPLE: &str = include_str!("../../../deploy/audit.example.toml");
/// `//Alice`'s ss58 address.
const ALICE: &str = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY";

fn run(args: &[&str]) -> (i32, String) {
    let out = Command::new(BIN).args(args).output().unwrap();
    (out.status.code().unwrap(), String::from_utf8(out.stdout).unwrap())
}

/// The example deployment file with `dir`'s fresh keys and Alice's URI in place of its
/// placeholders; `auditor` is the public key written as the auditor's.
fn deployment(dir: &Path, signer: &str, auditor: &str) -> String {
    filled(dir, EXAMPLE, "signer.toml", signer, auditor)
}

/// The auditor's example deployment file, filled in the same way.
fn audit_deployment(dir: &Path, signer: &str, auditor: &str) -> String {
    filled(dir, AUDIT_EXAMPLE, "audit.toml", signer, auditor)
}

fn filled(dir: &Path, example: &str, name: &str, signer: &str, auditor: &str) -> String {
    let filled = example
        .replace("<ss58 of the validator hotkey>", ALICE)
        .replace("<64 hex: ed25519 key that signs summaries>", signer)
        .replace("<64 hex: ed25519 key that signs verdicts>", auditor)
        .replace("/etc/sn46/", &format!("{}/", dir.display()));
    assert!(!filled.contains("= \"<"), "every placeholder of the example is filled:\n{filled}");
    let file = dir.join(name);
    std::fs::write(&file, filled).unwrap();
    file.to_string_lossy().into_owned()
}

/// A release build takes only `strict`, and says so offline: the start would refuse `localnet`
/// only after connecting, when the updater has already restarted onto the release.
#[test]
fn a_chain_check_mode_the_build_may_not_use_is_refused_offline() {
    use sn46_chain::ChainChecks;
    use sn46_epoch::deploy::Deployment;
    let release = |mode: ChainChecks| mode == ChainChecks::Strict;
    let strict = Deployment::parse(EXAMPLE).unwrap();
    assert_eq!(sn46_audit::chain_checks(&strict, release), Ok(ChainChecks::Strict));
    let text = EXAMPLE.replace("chain_checks = \"strict\"", "chain_checks = \"localnet\"");
    let localnet = Deployment::parse(&text).unwrap();
    assert!(sn46_audit::chain_checks(&localnet, release).is_err());
    assert_eq!(sn46_audit::chain_checks(&localnet, |_| true), Ok(ChainChecks::Localnet));
    let unknown = Deployment::parse(&text.replace("localnet", "lenient")).unwrap();
    assert!(sn46_audit::chain_checks(&unknown, |_| true).is_err());
}

#[test]
fn check_passes_the_example_deployment_and_refuses_with_78_what_the_operator_must_fix() {
    let dir = std::env::temp_dir().join(format!("sn46-check-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = |name: &str| dir.join(name).to_string_lossy().into_owned();
    let (_, signer) = run(&["--new-key", &path("signer.key")]);
    let (_, auditor) = run(&["--new-key", &path("auditor.key")]);
    std::fs::write(dir.join("hotkey.uri"), "//Alice\n").unwrap();
    let file = deployment(&dir, signer.trim(), auditor.trim());
    let check = |role: &str| run(&[&file, "--role", role, "--check"]).0;
    // The primary names its auditor's file, which is read too: missing, it is refused.
    assert_eq!(check("primary"), 78);
    audit_deployment(&dir, signer.trim(), auditor.trim());
    assert_eq!(check("primary"), 0);
    assert_eq!(check("watchdog"), 0);
    // The auditor's key rotated in audit.toml only: both files pass their own checks, and every
    // audit would be refused after the start.
    let (_, rotated) = run(&["--new-key", &path("auditor2.key")]);
    audit_deployment(&dir, signer.trim(), rotated.trim());
    assert_eq!(check("primary"), 78);
    audit_deployment(&dir, signer.trim(), auditor.trim());
    // Another hotkey's URI is refused offline, as the start refuses it once the chain answers.
    std::fs::write(dir.join("hotkey.uri"), "//Bob\n").unwrap();
    assert_eq!(check("primary"), 78);
    assert_eq!(check("watchdog"), 78);
    std::fs::write(dir.join("hotkey.uri"), "not a uri at all\n").unwrap();
    assert_eq!(check("watchdog"), 78);
    std::fs::write(dir.join("hotkey.uri"), "//Alice\n").unwrap();
    // The file naming another signer key: the key file is not the one bound.
    deployment(&dir, &"01".repeat(32), auditor.trim());
    assert_eq!(check("primary"), 78);
    assert_eq!(check("watchdog"), 0, "the watchdog holds no signer key");
    let missing = path("absent.toml");
    assert_eq!(run(&[&missing, "--role", "primary", "--check"]).0, 78);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn formats_prints_one_number() {
    let (code, out) = run(&["--formats"]);
    assert_eq!((code, out.trim()), (0, sn46_signer::FORMATS.to_string().as_str()));
}
