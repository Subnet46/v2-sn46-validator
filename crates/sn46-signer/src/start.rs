//! What the signer and the watchdog check once, before their first tick: the hotkey they hold is
//! the configured one, and the subnet knows it as a validator. A process that fails here never
//! writes anything to the chain.

use sn46_chain::{ChainClient, ClientError};
use sn46_types::ids::{Hotkey, Netuid, Uid};

/// Why a process refuses to start. Every one but `Chain` is the operator's to fix.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StartError {
    #[error("hotkey_uri_file holds the hotkey {held}, but validator_hotkey is {configured}")]
    OtherHotkey { held: Hotkey, configured: Hotkey },
    #[error("netuid {0} does not exist on this chain: check chain_url and netuid")]
    NoSubnet(u16),
    #[error(
        "the hotkey {hotkey} is not registered on netuid {netuid}: register it, stake to it until \
         it holds a validator permit, then start again"
    )]
    NotRegistered { hotkey: Hotkey, netuid: u16 },
    #[error(
        "the hotkey {hotkey} (uid {uid}) has no validator permit on netuid {netuid}: stake to it \
         until it holds one, then start again"
    )]
    NoPermit { hotkey: Hotkey, uid: u16, netuid: u16 },
    #[error("chain: {0}")]
    Chain(ClientError),
}

impl StartError {
    /// Whether waiting and starting again can fix it, without the operator.
    pub const fn passes(&self) -> bool {
        matches!(self, Self::Chain(ClientError::Unavailable))
    }
}

/// The uid of our hotkey on `netuid`, when it is the configured one and holds a validator permit.
pub async fn check_hotkey<C: ChainClient>(
    chain: &C,
    netuid: Netuid,
    held: &Hotkey,
    configured: &Hotkey,
) -> Result<Uid, StartError> {
    if held != configured {
        return Err(StartError::OtherHotkey { held: *held, configured: *configured });
    }
    match chain.subnet(netuid).await {
        Err(ClientError::NoSubnet) => return Err(StartError::NoSubnet(netuid.get())),
        Err(e) => return Err(StartError::Chain(e)),
        Ok(_) => {}
    }
    let graph = chain.metagraph(netuid).await.map_err(StartError::Chain)?;
    let hotkey = *held;
    let Some(uid) = graph.uid_of(held) else {
        return Err(StartError::NotRegistered { hotkey, netuid: netuid.get() });
    };
    if !graph.neuron(uid).is_some_and(|n| n.validator_permit) {
        return Err(StartError::NoPermit { hotkey, uid: uid.get(), netuid: netuid.get() });
    }
    Ok(uid)
}
