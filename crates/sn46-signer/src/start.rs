//! What the signer and the watchdog check once, before their first tick: the hotkey they hold is
//! the configured one, and the subnet knows it as a validator. A process that fails here never
//! writes anything to the chain.

use sn46_chain::{ChainClient, ClientError};
use sn46_epoch::view::payout_metagraph;
use sn46_payout::submit::{SubmitContext, SubmitRefusal, check_before_submit};
use sn46_types::epoch::WeightRow;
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
    #[error(
        "burn_uid {uid} cannot take the burn row ({why}): set it to the UID of the subnet owner \
         hotkey or another hotkey of the owner's coldkey; it may be this validator's own UID only \
         when this validator's hotkey is the subnet owner hotkey"
    )]
    BurnUid { uid: u16, why: SubmitRefusal },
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

/// The burn row `burn_uid` gives, through the P8 checks as the signer and the watchdog send it:
/// refused at start (exit 78, the operator's to fix) rather than on every tick.
pub async fn check_burn_uid<C: ChainClient>(
    chain: &C,
    netuid: Netuid,
    burn_uid: Uid,
    ours: &Hotkey,
) -> Result<(), StartError> {
    let mode = chain.subnet(netuid).await.map_err(StartError::Chain)?.mode;
    let graph = chain.metagraph(netuid).await.map_err(StartError::Chain)?;
    let submitter = graph.uid_of(ours).ok_or(StartError::Chain(ClientError::NoNeuron))?;
    let metagraph = payout_metagraph(&graph)
        .map_err(|_| StartError::Chain(ClientError::Decode("metagraph")))?;
    let context = SubmitContext {
        submitter,
        submitter_is_owner_hotkey: graph.is_owner_hotkey(ours),
        mode,
        metagraph: &metagraph,
    };
    let burn = WeightRow::all_burn(mode, burn_uid);
    check_before_submit(&burn, &context)
        .map_err(|why| StartError::BurnUid { uid: burn_uid.get(), why })
}
