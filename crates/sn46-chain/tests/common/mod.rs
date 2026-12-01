//! The local chain harness from the tests' side (scripts/v2-chain/localnet.sh). The live tests run
//! only when `SN46_LOCALNET_URL` names a local node and `SN46_LOCALNET_STATE` its state file;
//! otherwise they print SKIPPED and pass.
#![allow(dead_code)]

use sn46_chain::live::LiveChain;
use sn46_types::ids::{Netuid, Uid};
use subxt_signer::SecretUri;
use subxt_signer::sr25519::Keypair;

/// The live tests of one binary sign as the same hotkey: two extrinsics in flight from it compete
/// for one nonce and one is dropped. Each live test holds this for its whole run.
pub static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub struct Localnet {
    pub url: String,
    pub netuid: Netuid,
    pub burn_uid: Uid,
    pub state: serde_json::Value,
}

impl Localnet {
    /// The harness, or `None` (and SKIPPED on stderr) when it is not running.
    pub fn from_env(test: &str) -> Option<Self> {
        let (Ok(url), Ok(path)) =
            (std::env::var("SN46_LOCALNET_URL"), std::env::var("SN46_LOCALNET_STATE"))
        else {
            eprintln!("SKIPPED {test}: SN46_LOCALNET_URL and SN46_LOCALNET_STATE are not set");
            return None;
        };
        assert!(url.contains("127.0.0.1") || url.contains("localhost"), "local nodes only");
        let state: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let netuid = Netuid::new(u16::try_from(state["netuid"].as_u64().unwrap()).unwrap());
        let burn_uid = Uid::new(u16::try_from(state["burn_uid"].as_u64().unwrap()).unwrap());
        Some(Self { url, netuid, burn_uid, state })
    }

    pub fn uid(&self, name: &str) -> Uid {
        Uid::new(u16::try_from(self.state["accounts"][name]["uid"].as_u64().unwrap()).unwrap())
    }

    pub fn keypair(&self, name: &str) -> Keypair {
        let uri: SecretUri =
            self.state["accounts"][name]["hotkey_uri"].as_str().unwrap().parse().unwrap();
        Keypair::from_uri(&uri).unwrap()
    }

    pub fn hotkey(&self, name: &str) -> sn46_types::ids::Hotkey {
        sn46_types::ids::Hotkey::from_public_key(self.keypair(name).public_key().0)
    }
    pub async fn client(&self, name: &str) -> LiveChain {
        LiveChain::connect(&self.url, self.keypair(name)).await.unwrap()
    }
}
