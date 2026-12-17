//! `sn46-audit <file> --check`: the updater's preflight for the auditor, on the deployment file
//! as it is written today (`deploy/audit.example.toml`, filled in), without any network.

use std::process::Command;

use sn46_hop::crypto::SigningKey;

const BIN: &str = env!("CARGO_BIN_EXE_sn46-audit");
const EXAMPLE: &str = include_str!("../../../deploy/audit.example.toml");

#[test]
fn check_wants_the_auditor_key_the_file_names() {
    let dir = std::env::temp_dir().join(format!("sn46-audit-check-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let seed = [7u8; 32];
    let public = SigningKey::from_seed(&seed).unwrap().public_key();
    let hex = sn46_epoch::deploy::to_hex;
    std::fs::write(dir.join("auditor.key"), hex(&seed)).unwrap();
    let file = dir.join("audit.toml");
    let write = |auditor: &[u8; 32]| {
        let filled = EXAMPLE
            .replace(
                "<ss58 of the validator hotkey>",
                "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY",
            )
            .replace("<64 hex: ed25519 key that signs summaries>", &hex(&[1; 32]))
            .replace("<64 hex: ed25519 key that signs verdicts>", &hex(auditor))
            .replace("/etc/sn46/", &format!("{}/", dir.display()));
        assert!(!filled.contains("= \"<"), "every placeholder of the example is filled:\n{filled}");
        std::fs::write(&file, filled).unwrap();
    };
    let check = || Command::new(BIN).arg(&file).arg("--check").status().unwrap().code();
    write(&public);
    assert_eq!(check(), Some(0));
    write(&[2; 32]);
    assert_eq!(check(), Some(78), "the file names another auditor key");
    std::fs::remove_file(&file).unwrap();
    assert_eq!(check(), Some(78), "no deployment file");
    std::fs::remove_dir_all(&dir).unwrap();
}
