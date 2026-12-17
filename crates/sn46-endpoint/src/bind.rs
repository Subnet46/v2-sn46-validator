//! Binding the signer's and the auditor's keys to the validator hotkey (ADR 0026): at every start
//! the signer posts both public keys with a generation, in a text the hotkey signs. The
//! generation is the time of signing in Unix milliseconds; control takes one within 60 s of its
//! clock and above the one it holds, so a binding captured earlier is never put back.

use sn46_hop::http::hex;
use sn46_types::ids::Hotkey;
use sn46_types::trust::PublicKey;

use crate::{Call, EndpointError, HttpSource, KeyRole};

/// The route a binding is posted to.
pub const BIND: &str = "/v1/ledger/bind";
/// The largest answer to a binding read.
const BIND_ANSWER_BYTES_MAX: usize = 4 * 1024;

/// A validator's two keys and the generation of their binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub hotkey: Hotkey,
    pub signer: PublicKey,
    pub auditor: PublicKey,
    /// When the hotkey signed it, in Unix milliseconds.
    pub generation: u64,
}

impl Binding {
    pub const DOMAIN: &'static str = "sn46.v2.ledger-bind/1";

    /// The exact text the hotkey signs (sr25519), as control builds it.
    pub fn text(&self) -> String {
        debug_assert!(self.generation > 0, "a time of signing");
        format!(
            "{}\nhotkey={}\nsigner={}\nauditor={}\ngeneration={}",
            Self::DOMAIN,
            self.hotkey,
            hex(&self.signer),
            hex(&self.auditor),
            self.generation
        )
    }

    /// The JSON body of the request, with the hotkey's `signature` over [`Self::text`].
    fn body(&self, signature: &[u8; 64]) -> Vec<u8> {
        serde_json::json!({
            "hotkey": self.hotkey.to_string(),
            "signer_key": hex(&self.signer),
            "auditor_key": hex(&self.auditor),
            "generation": self.generation,
            "signature": hex(signature),
        })
        .to_string()
        .into_bytes()
    }
}

impl HttpSource {
    /// Binds this source's key as the signer's and `auditor` as the auditor's, in a binding of a
    /// generation above every one this process sent, signed by the hotkey through `sign`. The
    /// generation control took. A 409 ([`EndpointError::Rejected`]) is a later binding held:
    /// another signer runs with this hotkey, or this clock is behind.
    pub async fn bind(
        &self,
        auditor: PublicKey,
        sign: impl FnOnce(&[u8]) -> [u8; 64],
    ) -> Result<u64, EndpointError> {
        debug_assert_eq!(self.role, KeyRole::Signer, "the signer binds, with its own key");
        let binding = Binding {
            hotkey: self.validator,
            signer: self.key.public_key(),
            auditor,
            generation: self.next_generation(),
        };
        let body = binding.body(&sign(binding.text().as_bytes()));
        let call = Call {
            path: BIND,
            body: body.into(),
            signed: false,
            wait: self.limits.small,
            answer_max: BIND_ANSWER_BYTES_MAX,
        };
        self.post(&call).await?;
        Ok(binding.generation)
    }

    /// Now in Unix milliseconds, or one above the last generation when the clock did not move.
    fn next_generation(&self) -> u64 {
        use std::sync::atomic::Ordering::{AcqRel, Acquire};
        let now = crate::now_ms();
        let rise = |last: u64| Some(risen(now, last));
        let last = self.generation.fetch_update(AcqRel, Acquire, rise).unwrap_or(now);
        risen(now, last)
    }
}

/// The generation after `last` at `now_ms`: above it, and never 0, which control takes for no
/// time of signing (400), whatever the clock says.
const fn risen(now_ms: u64, last: u64) -> u64 {
    let above = last.saturating_add(1);
    if now_ms > above { now_ms } else { above }
}

#[cfg(test)]
mod tests {
    use super::risen;

    #[test]
    fn a_generation_rises_and_is_never_zero() {
        // A clock at the epoch (or before it: read as 0) on a first binding.
        assert_eq!(risen(0, 0), 1);
        assert_eq!(risen(5, 0), 5);
        assert_eq!(risen(5, 5), 6, "the clock did not move");
        assert_eq!(risen(3, 9), 10, "the clock went back");
        assert_eq!(risen(u64::MAX, u64::MAX), u64::MAX);
    }
}
