//! The subxt client for a real node (GRILL Q1), generated from the spec-497 metadata checked in
//! under `metadata/`. Rows are read and written for mechanism 0, whose storage index is the
//! netuid.

use sn46_types::epoch::{ConsensusMode, WeightRow};
use sn46_types::ids::{Block, Coldkey, Hotkey, Netuid, Uid};
use subxt::{OnlineClient, SubstrateConfig};
use subxt_signer::sr25519::Keypair;

use crate::{
    ChainChecks, ChainClient, ClientError, Head, Landed, Metagraph, NEURONS_MAX, Neuron, Refusal,
    Runtime, SubnetParams, row_lists,
};

#[subxt::subxt(runtime_metadata_path = "metadata/spec-497.scale")]
pub mod spec497 {}

use spec497::runtime_types::subtensor_runtime_common::{NetUid, NetUidStorageIndex};

/// The longest one public write may take, from its first storage read to its finalized outcome.
/// Finality on subtensor takes seconds; minutes without it mean the node or the chain is stuck.
pub const FINALIZE_WAIT: std::time::Duration = std::time::Duration::from_secs(180);

/// `future`, or `Unavailable` once `limit` has passed.
async fn with_deadline<T>(
    future: impl std::future::Future<Output = Result<T, ClientError>>,
    limit: std::time::Duration,
) -> Result<T, ClientError> {
    tokio::time::timeout(limit, future).await.unwrap_or(Err(ClientError::Unavailable))
}

/// The spec this client was generated for.
pub const SPEC_VERSION: u32 = 497;

/// A connection to one node, signing as one hotkey.
pub struct LiveChain {
    api: OnlineClient<SubstrateConfig>,
    /// The same connection's legacy RPC, for the best header (`chain_getHeader`).
    rpc: subxt::rpcs::LegacyRpcMethods<subxt::config::RpcConfigFor<SubstrateConfig>>,
    signer: Keypair,
    checks: ChainChecks,
}

impl std::fmt::Debug for LiveChain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the key: only whose it is.
        write!(f, "LiveChain(signer {:?})", self.signer.public_key().0)
    }
}

fn unavailable<E>(_: E) -> ClientError {
    ClientError::Unavailable
}

impl LiveChain {
    /// Connect and check the runtime is the one this build was generated for (start-up check).
    pub async fn connect(url: &str, signer: Keypair) -> Result<Self, ClientError> {
        Self::connect_with(url, signer, ChainChecks::Strict).await
    }

    /// As `connect`, with the metadata checks `checks` names. `Localnet` is refused by a release
    /// build (`ChainChecks::allowed`).
    pub async fn connect_with(
        url: &str,
        signer: Keypair,
        checks: ChainChecks,
    ) -> Result<Self, ClientError> {
        if !checks.allowed() {
            return Err(ClientError::ChecksNotAllowed);
        }
        let client = subxt::rpcs::RpcClient::from_insecure_url(url).await.map_err(unavailable)?;
        let rpc = subxt::rpcs::LegacyRpcMethods::new(client.clone());
        let api =
            OnlineClient::<SubstrateConfig>::from_rpc_client(client).await.map_err(unavailable)?;
        let at = api.at_current_block().await.map_err(unavailable)?;
        let fits = match checks {
            ChainChecks::Strict => spec497::is_codegen_valid_for(at.metadata_ref()),
            ChainChecks::Localnet => at.spec_version() == SPEC_VERSION,
        };
        if !fits {
            return Err(ClientError::RuntimeMismatch { got: at.spec_version() });
        }
        Ok(Self { api, rpc, signer, checks })
    }

    async fn at(&self) -> Result<AtBlock, ClientError> {
        self.api.at_current_block().await.map_err(unavailable)
    }
}

type AtBlock = subxt::client::ClientAtBlock<
    SubstrateConfig,
    subxt::client::OnlineClientAtBlockImpl<SubstrateConfig>,
>;

/// The custom code in a refusal text from the transaction pool ("Custom error: 6"), if any.
pub fn custom_code(text: &str) -> Option<u8> {
    let at = text.find("Custom error: ")?;
    let rest = text.get(at.saturating_add("Custom error: ".len())..)?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

fn refused(text: &str) -> ClientError {
    custom_code(text)
        .map_or(ClientError::Unavailable, |code| ClientError::Refused(Refusal::from_custom(code)))
}

/// An included extrinsic that failed in dispatch is a refusal with the pallet error's name
/// (`SubtensorModule.UidVecContainInvalidOne`), never an outage (Codex pass 2). Only a failure to
/// fetch or read the block's events is `Unavailable`.
fn dispatch_refusal(error: &subxt::error::TransactionEventsError) -> ClientError {
    use subxt::error::{DispatchError, TransactionEventsError as E};
    match error {
        E::ExtrinsicFailed(DispatchError::Module(module)) => {
            let name = module.details().map_or_else(
                |_| format!("module {}.{}", module.pallet_index(), module.error_index()),
                |d| format!("{}.{}", d.pallet.name(), d.variant.name),
            );
            ClientError::Refused(Refusal::Module(name))
        }
        E::ExtrinsicFailed(other) => ClientError::Refused(Refusal::Module(format!("{other:?}"))),
        E::CannotDecodeDispatchError { .. } => {
            ClientError::Refused(Refusal::Module("undecodable dispatch error".into()))
        }
        _ => ClientError::Unavailable,
    }
}

fn netuid(n: Netuid) -> NetUid {
    NetUid(n.get())
}

/// Mechanism 0: its storage index is the netuid itself.
fn index(n: Netuid) -> NetUidStorageIndex {
    NetUidStorageIndex(n.get())
}

/// Reads one storage value. Under `Strict` the entry's metadata hash must equal the node's. Under
/// `Localnet` it is not compared: it covers the entry's default value, which test builds change
/// (the DO localnet's fast-block `Tempo` default); the value is still decoded against the node's
/// own type for the entry, so a changed shape fails either way.
async fn fetch<K, V, P>(
    checks: ChainChecks,
    at: &AtBlock,
    address: subxt::storage::StaticAddress<K, V, P>,
    keys: K,
) -> Result<V, ClientError>
where
    subxt::storage::StaticAddress<K, V, P>: subxt::storage::Address<KeyParts = K, Value = V>,
    V: subxt::ext::scale_decode::DecodeAsType,
{
    let address = match checks {
        ChainChecks::Strict => address,
        ChainChecks::Localnet => address.unvalidated(),
    };
    let entry = at.storage().entry(address).map_err(|_| ClientError::Decode("storage entry"))?;
    let value = entry.fetch(keys).await.map_err(unavailable)?;
    value.decode().map_err(|_| ClientError::Decode("storage value"))
}

impl LiveChain {
    async fn neurons(&self, at: &AtBlock, n: Netuid) -> Result<Vec<Neuron>, ClientError> {
        let api = spec497::storage().subtensor_module();
        let count = fetch(self.checks, at, api.subnetwork_n(), (netuid(n),)).await?;
        let permits = fetch(self.checks, at, api.validator_permit(), (netuid(n),)).await?;
        let mut neurons = Vec::with_capacity(usize::from(count).min(NEURONS_MAX));
        for uid in 0..count.min(u16::try_from(NEURONS_MAX).unwrap_or(u16::MAX)) {
            let hot = fetch(self.checks, at, api.keys(), (netuid(n), uid)).await?;
            let cold = fetch(self.checks, at, api.owner(), (hot,)).await?;
            let stake = fetch(self.checks, at, api.total_hotkey_alpha(), (hot, netuid(n))).await?;
            neurons.push(Neuron {
                uid: Uid::new(uid),
                hotkey: Hotkey::from_public_key(hot.0),
                coldkey: Coldkey::from_public_key(cold.0),
                validator_permit: permits.get(usize::from(uid)).copied().unwrap_or(false),
                stake_rao: stake.0,
            });
        }
        debug_assert!(neurons.is_sorted_by(|a, b| a.uid < b.uid));
        Ok(neurons)
    }

    /// Sign, submit, wait for finality and read the outcome. Callers run it inside
    /// `with_deadline` together with their storage reads (Codex passes 4 and 5).
    async fn submit_unbounded<C: subxt::tx::Payload>(
        &self,
        call: &C,
    ) -> Result<Landed, ClientError> {
        let at = self.at().await?;
        let progress = at
            .transactions()
            .sign_and_submit_then_watch_default(call, &self.signer)
            .await
            .map_err(|e| refused(&e.to_string()))?;
        let in_block = progress.wait_for_finalized().await.map_err(|e| refused(&e.to_string()))?;
        let hash = in_block.block_hash();
        in_block.wait_for_success().await.map_err(|e| dispatch_refusal(&e))?;
        let block = self.api.at_block(hash).await.map_err(unavailable)?;
        Ok(Landed { block: Block::new(block.block_number()) })
    }

    /// The subnet's settings in one block's state.
    async fn params_in(&self, at: &AtBlock, n: Netuid) -> Result<SubnetParams, ClientError> {
        let api = spec497::storage().subtensor_module();
        // Storage maps answer defaults for a subnet that does not exist (Codex pass 4).
        if !fetch(self.checks, at, api.networks_added(), (netuid(n),)).await? {
            return Err(ClientError::NoSubnet);
        }
        let mode = match fetch(self.checks, at, api.subnet_epoch_consensus(), (netuid(n),)).await? {
            spec497::runtime_types::pallet_subtensor::pallet::EpochConsensus::Yuma => {
                ConsensusMode::Yuma
            }
            spec497::runtime_types::pallet_subtensor::pallet::EpochConsensus::Null => {
                ConsensusMode::Null
            }
        };
        Ok(SubnetParams {
            netuid: n,
            tempo: fetch(self.checks, at, api.tempo(), (netuid(n),)).await?,
            mode,
            commit_reveal: fetch(
                self.checks,
                at,
                api.commit_reveal_weights_enabled(),
                (netuid(n),),
            )
            .await?,
            weights_rate_limit: fetch(self.checks, at, api.weights_set_rate_limit(), (netuid(n),))
                .await?,
            activity_cutoff_blocks: crate::activity_cutoff_blocks(
                fetch(self.checks, at, api.activity_cutoff_factor_milli(), (netuid(n),))
                    .await?
                    .into(),
                fetch(self.checks, at, api.tempo(), (netuid(n),)).await?,
            ),
            last_epoch_block: Block::new(
                fetch(self.checks, at, api.last_mechansim_step_block(), (netuid(n),)).await?,
            ),
            reveal_period_epochs: fetch(self.checks, at, api.reveal_period_epochs(), (netuid(n),))
                .await?,
            version_key: fetch(self.checks, at, api.weights_version_key(), (netuid(n),)).await?,
        })
    }

    async fn commit_unbounded(
        &self,
        n: Netuid,
        row: &WeightRow,
        round: u64,
    ) -> Result<Landed, ClientError> {
        let at = self.at().await?;
        let api = spec497::storage().subtensor_module();
        let version = fetch(self.checks, &at, api.commit_reveal_weights_version(), ()).await?;
        let key = fetch(self.checks, &at, api.weights_version_key(), (netuid(n),)).await?;
        let plaintext = crate::reveal::payload(&self.hotkey(), row, key);
        let ciphertext = crate::reveal::encrypt(&plaintext, round)?;
        let commit =
            spec497::runtime_types::bounded_collections::bounded_vec::BoundedVec(ciphertext);
        let call = spec497::transactions().subtensor_module().commit_timelocked_weights(
            netuid(n),
            commit,
            round,
            version,
        );
        self.submit_unbounded(&call).await
    }

    /// The hotkey this client signs as.
    pub fn hotkey(&self) -> Hotkey {
        Hotkey::from_public_key(self.signer.public_key().0)
    }
}

impl ChainClient for LiveChain {
    async fn runtime(&self) -> Result<Runtime, ClientError> {
        let at = self.at().await?;
        let hash = at.metadata_ref().hasher().hash();
        Ok(Runtime { spec_version: at.spec_version(), metadata_hash: hash })
    }

    async fn head(&self) -> Result<Head, ClientError> {
        let at = self.at().await?;
        let now = fetch(self.checks, &at, spec497::storage().timestamp().now(), ()).await?;
        Ok(Head { block: Block::new(at.block_number()), timestamp_ms: now })
    }

    async fn subnet(&self, n: Netuid) -> Result<SubnetParams, ClientError> {
        let at = self.at().await?;
        self.params_in(&at, n).await
    }

    async fn subnet_at(&self, n: Netuid, block: Block) -> Result<SubnetParams, ClientError> {
        let at = self.api.at_block(block.get()).await.map_err(unavailable)?;
        self.params_in(&at, n).await
    }

    async fn metagraph(&self, n: Netuid) -> Result<Metagraph, ClientError> {
        let at = self.at().await?;
        let api = spec497::storage().subtensor_module();
        let owner = fetch(self.checks, &at, api.subnet_owner(), (netuid(n),)).await?;
        let neurons = self.neurons(&at, n).await?;
        Ok(Metagraph {
            netuid: n,
            block: Block::new(at.block_number()),
            owner_coldkey: Coldkey::from_public_key(owner.0),
            neurons,
        })
    }

    async fn weights(&self, n: Netuid, uid: Uid) -> Result<Vec<(Uid, u16)>, ClientError> {
        let at = self.at().await?;
        let api = spec497::storage().subtensor_module();
        let row = fetch(self.checks, &at, api.weights(), (index(n), uid.get())).await?;
        let mut row: Vec<(Uid, u16)> =
            row.into_iter().filter(|(_, w)| *w > 0).map(|(u, w)| (Uid::new(u), w)).collect();
        row.sort_unstable_by_key(|(u, _)| *u);
        Ok(row)
    }

    async fn pending_server_emission(&self, n: Netuid) -> Result<u64, ClientError> {
        let at = self.at().await?;
        let api = spec497::storage().subtensor_module();
        Ok(fetch(self.checks, &at, api.pending_server_emission(), (netuid(n),)).await?.0)
    }

    async fn drand_round(&self) -> Result<u64, ClientError> {
        let at = self.at().await?;
        fetch(self.checks, &at, spec497::storage().drand().last_stored_round(), ()).await
    }

    async fn set_weights(&self, n: Netuid, row: &WeightRow) -> Result<Landed, ClientError> {
        // The whole write inside one deadline, its storage reads included (Codex pass 5).
        let write = async {
            let params = self.subnet(n).await?;
            let (uids, weights) = row_lists(row);
            debug_assert_eq!(uids.len(), weights.len());
            let call = spec497::transactions().subtensor_module().set_weights(
                netuid(n),
                uids,
                weights,
                params.version_key,
            );
            self.submit_unbounded(&call).await
        };
        with_deadline(write, FINALIZE_WAIT).await
    }

    async fn drand_round_at(&self, block: Block) -> Result<u64, ClientError> {
        let at = self.api.at_block(block.get()).await.map_err(unavailable)?;
        fetch(self.checks, &at, spec497::storage().drand().last_stored_round(), ()).await
    }

    async fn tip(&self) -> Result<Head, ClientError> {
        // The best header as the node reports it. Not the best-block stream's first item: on
        // chainHead_v1 that is a finalized block (Codex pass 4).
        let header = self.rpc.chain_get_header(None).await.map_err(unavailable)?;
        let number = header.ok_or(ClientError::Unavailable)?.number;
        let at = self.api.at_block(number).await.map_err(unavailable)?;
        let now = fetch(self.checks, &at, spec497::storage().timestamp().now(), ()).await?;
        Ok(Head { block: Block::new(at.block_number()), timestamp_ms: now })
    }

    async fn last_epoch_at(&self, n: Netuid, block: Block) -> Result<Block, ClientError> {
        let at = self.api.at_block(block.get()).await.map_err(unavailable)?;
        let api = spec497::storage().subtensor_module();
        Ok(Block::new(
            fetch(self.checks, &at, api.last_mechansim_step_block(), (netuid(n),)).await?,
        ))
    }

    async fn timestamp_at(&self, block: Block) -> Result<u64, ClientError> {
        let at = self.api.at_block(block.get()).await.map_err(unavailable)?;
        fetch(self.checks, &at, spec497::storage().timestamp().now(), ()).await
    }

    async fn commit_row(
        &self,
        n: Netuid,
        row: &WeightRow,
        round: u64,
    ) -> Result<Landed, ClientError> {
        // The whole write inside one deadline, its storage reads included (Codex pass 5).
        with_deadline(self.commit_unbounded(n, row, round), FINALIZE_WAIT).await
    }

    async fn metagraph_at(&self, n: Netuid, block: Block) -> Result<Metagraph, ClientError> {
        let at = self.api.at_block(block.get()).await.map_err(unavailable)?;
        let api = spec497::storage().subtensor_module();
        let owner = fetch(self.checks, &at, api.subnet_owner(), (netuid(n),)).await?;
        let neurons = self.neurons(&at, n).await?;
        Ok(Metagraph {
            netuid: n,
            block: Block::new(at.block_number()),
            owner_coldkey: Coldkey::from_public_key(owner.0),
            neurons,
        })
    }

    async fn pending_server_emission_at(
        &self,
        n: Netuid,
        block: Block,
    ) -> Result<u64, ClientError> {
        let at = self.api.at_block(block.get()).await.map_err(unavailable)?;
        let api = spec497::storage().subtensor_module();
        Ok(fetch(self.checks, &at, api.pending_server_emission(), (netuid(n),)).await?.0)
    }

    async fn hotkey_alpha_at(
        &self,
        n: Netuid,
        hotkey: &Hotkey,
        block: Block,
    ) -> Result<u64, ClientError> {
        let at = self.api.at_block(block.get()).await.map_err(unavailable)?;
        let api = spec497::storage().subtensor_module();
        let account = subxt::utils::AccountId32(*hotkey.public_key());
        Ok(fetch(self.checks, &at, api.total_hotkey_alpha(), (account, netuid(n))).await?.0)
    }

    async fn last_update(&self, n: Netuid, uid: Uid) -> Result<Block, ClientError> {
        let at = self.at().await?;
        let api = spec497::storage().subtensor_module();
        let updates = fetch(self.checks, &at, api.last_update(), (index(n),)).await?;
        Ok(Block::new(updates.get(usize::from(uid.get())).copied().unwrap_or(0)))
    }

    async fn revealed_row_at(
        &self,
        n: Netuid,
        who: &Hotkey,
        block: Block,
    ) -> Result<Option<Vec<(Uid, u16)>>, ClientError> {
        use spec497::subtensor_module::events::TimelockedWeightsRevealed;
        let at = self.api.at_block(block.get()).await.map_err(unavailable)?;
        let events = at.events().fetch().await.map_err(unavailable)?;
        let ours = *who.public_key();
        let mut opened = false;
        for event in events.find::<TimelockedWeightsRevealed>() {
            let event = event.map_err(|_| ClientError::Decode("reveal event"))?;
            opened |= event.0.0 == n.get() && event.1.0 == ours;
        }
        if !opened {
            return Ok(None);
        }
        let graph = spec497::storage().subtensor_module();
        let uid =
            fetch(self.checks, &at, graph.uids(), (netuid(n), subxt::utils::AccountId32(ours)))
                .await?;
        let row = fetch(self.checks, &at, graph.weights(), (index(n), uid)).await?;
        let mut row: Vec<(Uid, u16)> =
            row.into_iter().filter(|(_, w)| *w > 0).map(|(u, w)| (Uid::new(u), w)).collect();
        row.sort_unstable_by_key(|(u, _)| *u);
        Ok(Some(row))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_wait_that_never_ends_is_cut_off_as_unavailable() {
        // Codex pass 3: a node that stays connected but stops finalizing must not hang a
        // submission for ever.
        let never = std::future::pending::<Result<u8, ClientError>>();
        let cut = with_deadline(never, std::time::Duration::from_millis(20)).await;
        assert_eq!(cut, Err(ClientError::Unavailable));
        let quick = with_deadline(async { Ok::<u8, ClientError>(7) }, FINALIZE_WAIT).await;
        assert_eq!(quick, Ok(7));
    }

    #[test]
    fn a_custom_code_is_read_from_the_pool_refusal() {
        let text = "Transaction is invalid: Invalid Transaction: Custom error: 6";
        assert_eq!(custom_code(text), Some(6));
        assert_eq!(custom_code("Custom error: 255 (x)"), Some(255));
        assert_eq!(custom_code("Custom error: "), None);
        assert_eq!(custom_code("Bad origin"), None);
        assert_eq!(refused(text), ClientError::Refused(Refusal::TooFast));
    }
}
