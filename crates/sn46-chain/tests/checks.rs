//! The chain client's metadata checks: strict unless a dev build is told otherwise.

use sn46_chain::ChainChecks;

#[test]
fn the_default_is_strict_and_unknown_names_are_refused() {
    assert_eq!(ChainChecks::default(), ChainChecks::Strict);
    assert_eq!(ChainChecks::parse(None), Some(ChainChecks::Strict));
    assert_eq!(ChainChecks::parse(Some("strict")), Some(ChainChecks::Strict));
    assert_eq!(ChainChecks::parse(Some("localnet")), Some(ChainChecks::Localnet));
    assert_eq!(ChainChecks::parse(Some("loose")), None);
}

/// `cargo test --release` runs this with `debug_assertions` off: the release refusal.
#[test]
fn only_a_dev_build_allows_localnet() {
    assert!(ChainChecks::Strict.allowed());
    assert_eq!(ChainChecks::Localnet.allowed(), cfg!(debug_assertions));
}
