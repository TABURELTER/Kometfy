//! OPEN-CORE STUB of Kometfy's WARP module.
//!
//! The real module (WARP registration, endpoint scanning and probing, profile generation, the daily quota and its
//! throttle) is part of the closed Kometfy app and is not published. This stub keeps the names the rest of the open
//! core uses, so the core builds and its tests run: every WARP operation answers that WARP is not built in, nothing
//! here opens a connection, and a core built from this repository never contacts Cloudflare.
//! The one real piece is the P-256 key conversion in `crypto`, which `masque://` share links need.

use std::{collections::HashMap, path::PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{Error, Result};

pub const DEFAULT_DAILY_LIMIT_MB: u64 = 500;
pub const DEFAULT_THROTTLE_KBPS: u32 = 800;
pub const DEFAULT_STATS_BONUS_MB: u64 = 100;
pub const BYTES_PER_MB: u64 = 1024 * 1024;

pub(crate) fn not_built_in() -> Error {
    Error::msg("WARP is not part of the open core")
}

/// A promo grant as the app shows it (always empty here).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PromoGrant {
    pub code: String,
}

/// The WARP quota snapshot in the app state; the open core has no WARP, so it stays empty.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WarpQuota {
    pub day: String,
    pub used_bytes: u64,
    pub base_mb: u64,
    pub bonus_mb: u64,
    pub limit_mb: u64,
    pub limit_bytes: u64,
    pub remaining_bytes: u64,
    #[serde(default)]
    pub pro_active: bool,
    pub unlimited: bool,
    pub exhausted: bool,
    pub throttled: bool,
    pub throttle_kbps: u32,
    pub active_is_warp: bool,
    pub promo_code: Option<String>,
    pub pro_until: Option<String>,
    #[serde(default)]
    pub active_promos: Vec<PromoGrant>,
}

/// Counts nothing and stores nothing.
#[derive(Debug, Default)]
pub struct WarpQuotaTracker;

impl WarpQuotaTracker {
    pub fn open(_path: PathBuf) -> Self {
        Self
    }
    pub fn snapshot(&self, _base_mb: u64, _throttle_kbps: u32, _active_is_warp: bool) -> WarpQuota {
        WarpQuota::default()
    }
    pub fn record_bytes(&self, _bytes: u64, _base_mb: u64, _throttle_kbps: u32) -> (WarpQuota, bool) {
        (WarpQuota::default(), false)
    }
    pub fn set_gifts(&self, _gifts: Vec<(i64, i64)>) {}
    pub fn flush(&self) {}
}

/// Bytes the WARP route moved since the last poll: none without WARP.
pub fn warp_connections_delta(_snapshot: &Value, _prev: &mut HashMap<String, u64>) -> u64 {
    0
}

/// The outcome of an endpoint scan (never produced here).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanReport {}

/// The bandwidth relay used once the daily quota runs out (never started here).
#[derive(Debug, Default)]
pub struct WarpThrottleRelay;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WarpProfileMode {
    #[default]
    Awg,
    Wg,
    Masque,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AwgPreset {}

impl AwgPreset {
    pub fn default_awg() -> Self {
        Self {}
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MasqueCredentials {}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WarpAccount {
    pub private_key: String,
    pub masque: Option<MasqueCredentials>,
}

pub fn build_mihomo_yaml(
    _mode: WarpProfileMode,
    _primary: &WarpAccount,
    _secondary: Option<&WarpAccount>,
    _endpoints: &[String],
    _inner_endpoints: &[String],
    _preset: &AwgPreset,
    _ipv6_enabled: bool,
) -> Result<String> {
    Err(not_built_in())
}

pub mod config {
    /// WARP's nodes go into files of their own in the closed app; there are none here.
    pub fn with_slots(yaml: &str, _dir: &std::path::Path, _own_profile: bool) -> crate::error::Result<String> {
        Ok(yaml.to_string())
    }
}

pub mod account {
    pub use super::{MasqueCredentials, WarpAccount};

    /// A WARP account JSON is not recognised here, so the text is read as an ordinary subscription.
    pub fn parse_external_account_json(_text: &str) -> Option<WarpAccount> {
        None
    }
}

/// P-256 keys for `masque://` links: mihomo wants the private key as SEC 1 DER and the public one as SPKI DER.
pub mod crypto {
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    use ring::{
        rand::SystemRandom,
        signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING},
    };

    use crate::error::{Error, Result};

    const P256_SPKI_PREFIX: &[u8] = &[
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
        0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    const P256_SEC1_HEAD: &[u8] = &[0x30, 0x77, 0x02, 0x01, 0x01, 0x04, 0x20];
    const P256_SEC1_MID: &[u8] =
        &[0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0xa1, 0x44, 0x03, 0x42, 0x00];

    /// `(sec1_private_b64, spki_public_b64)` of a fresh P-256 key pair.
    pub fn generate_masque_p256_keys() -> Result<(String, String)> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
            .map_err(|_| Error::msg("P-256 keygen failed"))?;
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .map_err(|_| Error::msg("P-256 parse failed"))?;
        let pub_uncompressed = pair.public_key().as_ref();
        if pub_uncompressed.len() != 65 || pub_uncompressed[0] != 0x04 {
            return Err(Error::msg("unexpected P-256 public key length"));
        }
        let scalar = scalar_from_pkcs8(pkcs8.as_ref())?;
        let mut spki = P256_SPKI_PREFIX.to_vec();
        spki.extend_from_slice(pub_uncompressed);
        Ok((B64.encode(sec1(&scalar, pub_uncompressed)), B64.encode(spki)))
    }

    /// A P-256 private key (SEC 1 DER, PKCS#8 DER or PEM) as base64 SEC 1 DER.
    pub fn normalize_masque_private_key(input: &str) -> Result<String> {
        let stripped: String =
            input.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with("-----")).collect();
        let der = crate::links::b64_decode_any(&stripped).ok_or_else(|| Error::msg("invalid base64 MASQUE private key"))?;
        if der.len() >= 39 && der[0] == 0x30 && der[2..7] == [0x02, 0x01, 0x01, 0x04, 0x20] {
            return Ok(B64.encode(&der));
        }
        let rng = SystemRandom::new();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &der, &rng)
            .map_err(|_| Error::msg("unsupported EC private key (expected P-256 SEC 1 or PKCS#8)"))?;
        let scalar = scalar_from_pkcs8(&der)?;
        Ok(B64.encode(sec1(&scalar, pair.public_key().as_ref())))
    }

    fn sec1(scalar: &[u8; 32], pub_uncompressed: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(121);
        out.extend_from_slice(P256_SEC1_HEAD);
        out.extend_from_slice(scalar);
        out.extend_from_slice(P256_SEC1_MID);
        out.extend_from_slice(pub_uncompressed);
        out
    }

    fn scalar_from_pkcs8(der: &[u8]) -> Result<[u8; 32]> {
        const MARKER: &[u8] = &[0x02, 0x01, 0x01, 0x04, 0x20];
        let pos = der
            .windows(MARKER.len())
            .position(|w| w == MARKER)
            .ok_or_else(|| Error::msg("could not locate P-256 scalar inside PKCS#8 DER"))?;
        let start = pos + MARKER.len();
        let bytes = der.get(start..start + 32).ok_or_else(|| Error::msg("truncated P-256 scalar in PKCS#8 DER"))?;
        let mut scalar = [0u8; 32];
        scalar.copy_from_slice(bytes);
        Ok(scalar)
    }
}
