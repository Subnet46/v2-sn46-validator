//! The TAO/USD quote the pool is valued at, with the chain's moving alpha price
//! (`sn46_epoch::view::units_per_alpha_from`). The signer asks for one per fresh close and keeps
//! the last good one; the auditor asks for its own and accepts the signed price within
//! [`BAND_BP`] of what its quote gives.

use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Limited};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;

/// CoinGecko's simple price for TAO: `{"bittensor":{"usd":146.88}}`.
pub const DEFAULT_TAO_PRICE_URL: &str =
    "https://api.coingecko.com/api/v3/simple/price?ids=bittensor&vs_currencies=usd";
/// The largest answer read; the real one is under 40 bytes.
pub const ANSWER_BYTES_MAX: usize = 4_096;
/// How long one ask may take, the answer's body included.
pub const ASK_TIMEOUT: Duration = Duration::from_secs(5);
/// The signer asks at most once a minute, whether or not the last ask was answered.
pub const ASK_INTERVAL_MIN: Duration = Duration::from_secs(60);
/// One cent to a million dollars per TAO.
pub const CENTS_MAX: u64 = 100_000_000;
/// How far, in basis points of the auditor's own price, the signed price may be.
pub const BAND_BP: u64 = 500;
/// How often the auditor asks before it fails the epoch for want of a quote.
pub const AUDIT_ASKS: u32 = 3;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PriceError {
    #[error("the TAO price source could not be reached")]
    Unreachable,
    #[error("the TAO price source answered {0}")]
    Status(u16),
    #[error("the TAO price answer is not a price: {0}")]
    Answer(&'static str),
    #[error("TLS: {0}")]
    Tls(String),
    #[error("no TAO price yet and no tao_usd_fallback_cents")]
    NoQuote,
}

/// Asks one URL for the TAO/USD price.
#[derive(Debug)]
pub struct TaoQuotes {
    url: hyper::Uri,
    client: Client<hyper_rustls::HttpsConnector<HttpConnector>, Empty<Bytes>>,
}

impl TaoQuotes {
    pub fn new(url: &str) -> Result<Self, PriceError> {
        let url = url.parse::<hyper::Uri>().map_err(|_| PriceError::Answer("tao_price_url"))?;
        let roots =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| PriceError::Tls(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let https = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(tls)
            .https_or_http()
            .enable_http1()
            .build();
        Ok(Self { url, client: Client::builder(TokioExecutor::new()).build(https) })
    }

    /// The price in cents, asked once, within [`ASK_TIMEOUT`].
    pub async fn cents(&self) -> Result<u64, PriceError> {
        tokio::time::timeout(ASK_TIMEOUT, self.ask()).await.map_err(|_| PriceError::Unreachable)?
    }

    async fn ask(&self) -> Result<u64, PriceError> {
        let request = hyper::Request::get(self.url.clone())
            .header("accept", "application/json")
            .header("user-agent", "sn46-validator")
            .body(Empty::new())
            .map_err(|_| PriceError::Unreachable)?;
        let response = self.client.request(request).await.map_err(|_| PriceError::Unreachable)?;
        let status = response.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(PriceError::Status(status));
        }
        let body = Limited::new(response.into_body(), ANSWER_BYTES_MAX)
            .collect()
            .await
            .map_err(|_| PriceError::Answer("unreadable or too long"))?
            .to_bytes();
        parse_cents(&body)
    }

    /// The auditor's quote: up to [`AUDIT_ASKS`] asks, a second apart. `None` when none answered.
    pub async fn audit_cents(&self) -> Option<u64> {
        for ask in 0..AUDIT_ASKS {
            if ask > 0 {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            if let Ok(cents) = self.cents().await {
                return Some(cents);
            }
        }
        None
    }
}

/// `bittensor.usd` as whole cents, rounded; one cent to [`CENTS_MAX`].
pub fn parse_cents(body: &[u8]) -> Result<u64, PriceError> {
    #[derive(serde::Deserialize)]
    struct Answer {
        bittensor: Coin,
    }
    #[derive(serde::Deserialize)]
    struct Coin {
        usd: f64,
    }
    let usd = serde_json::from_slice::<Answer>(body)
        .map_err(|_| PriceError::Answer("no bittensor.usd number"))?
        .bittensor
        .usd;
    let cents = (usd * 100.0).round();
    #[expect(clippy::cast_precision_loss, reason = "CENTS_MAX is exact in an f64")]
    let in_range = cents.is_finite() && cents >= 1.0 && cents <= CENTS_MAX as f64;
    if !in_range {
        return Err(PriceError::Answer("out of range"));
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a whole number from 1 to CENTS_MAX"
    )]
    Ok(cents as u64)
}

/// The signer's quote: asked at most once per [`ASK_INTERVAL_MIN`]; when an ask fails, the last
/// good quote whatever its age (the auditor's own quote bounds how stale it may be); before any,
/// the fallback.
#[derive(Debug)]
pub struct QuoteCache {
    /// None: never asks, the fallback is the quote (tests, a test chain without the internet).
    source: Option<TaoQuotes>,
    fallback: Option<u64>,
    last_good: Option<u64>,
    last_asked: Option<Instant>,
}

impl QuoteCache {
    pub const fn new(source: Option<TaoQuotes>, fallback: Option<u64>) -> Self {
        Self { source, fallback, last_good: None, last_asked: None }
    }

    pub async fn current(&mut self, now: Instant) -> Result<u64, PriceError> {
        let due =
            self.last_asked.is_none_or(|at| now.saturating_duration_since(at) >= ASK_INTERVAL_MIN);
        if let Some(source) = &self.source
            && due
        {
            self.last_asked = Some(now);
            if let Ok(cents) = source.cents().await {
                self.last_good = Some(cents);
            }
        }
        self.last_good.or(self.fallback).ok_or(PriceError::NoQuote)
    }
}

/// Whether `signed` is within [`BAND_BP`] of `own`.
pub fn within_band(signed: u64, own: u64) -> bool {
    let gap = u128::from(signed.abs_diff(own)).saturating_mul(10_000);
    gap <= u128::from(own).saturating_mul(u128::from(BAND_BP))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_answer_is_read_as_whole_cents() {
        assert_eq!(parse_cents(br#"{"bittensor":{"usd":146.88}}"#), Ok(14_688));
        assert_eq!(parse_cents(br#"{"bittensor":{"usd":146.884}}"#), Ok(14_688));
        assert_eq!(parse_cents(br#"{"bittensor":{"usd":0.01}}"#), Ok(1));
        for bad in [
            &br#"{"bittensor":{"usd":0}}"#[..],
            br#"{"bittensor":{"usd":-3}}"#,
            br#"{"bittensor":{"usd":2000000}}"#,
            br#"{"bittensor":{"usd":"146"}}"#,
            br#"{"tao":{"usd":146}}"#,
            b"<html>",
        ] {
            assert!(parse_cents(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn the_band_is_five_percent_of_the_auditors_price() {
        assert!(within_band(1_050, 1_000));
        assert!(within_band(950, 1_000));
        assert!(!within_band(1_051, 1_000));
        assert!(!within_band(949, 1_000));
        assert!(within_band(u64::MAX, u64::MAX));
    }

    #[tokio::test]
    async fn without_a_source_the_fallback_is_the_quote() {
        let now = Instant::now();
        assert_eq!(QuoteCache::new(None, Some(15_000)).current(now).await, Ok(15_000));
        assert_eq!(QuoteCache::new(None, None).current(now).await, Err(PriceError::NoQuote));
    }

    #[tokio::test]
    async fn a_failed_ask_keeps_the_last_good_quote_and_waits_a_minute() {
        // Nothing listens on port 9 of localhost: every ask fails at once.
        let source = TaoQuotes::new("http://127.0.0.1:9/").unwrap();
        let mut cache = QuoteCache::new(Some(source), Some(15_000));
        let start = Instant::now();
        assert_eq!(cache.current(start).await, Ok(15_000), "the fallback before any answer");
        cache.last_good = Some(14_688);
        assert_eq!(cache.current(start).await, Ok(14_688), "the last good one after");
        assert_eq!(cache.last_asked, Some(start), "not asked again within the minute");
        let later = start + ASK_INTERVAL_MIN;
        assert_eq!(cache.current(later).await, Ok(14_688));
        assert_eq!(cache.last_asked, Some(later), "asked again after it");
    }
}
