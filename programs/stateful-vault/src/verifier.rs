//! Pluggable PQ verifier boundary / Degistirilebilir PQ dogrulayici siniri.
//!
//! `lib.rs` only calls `verify_pq_signature` with a `PqPublicKey` (root + public
//! seed, as stored in `VaultState`) and the canonical message from `message.rs`.
//! To swap in an external scheme (QuipNetwork/hashsigs-rs, lean-pqc, ...):
//!   1. add the crate as an optional dependency behind a new cargo feature,
//!   2. implement `PqVerifier` for a new struct,
//!   3. select it as `ActiveVerifier` under that feature below.
//! Nothing else in the program changes.

use anchor_lang::prelude::*;

/// Public key committed on-chain: Merkle root + per-key public seed.
#[derive(Clone, Copy)]
pub struct PqPublicKey<'a> {
    pub root: &'a [u8; 32],
    pub seed: &'a [u8; 32],
    /// Merkle tree depth committed at initialize (signature auth path must match).
    pub depth: u8,
}

pub trait PqVerifier {
    /// Largest signature this scheme can produce (sizes the signature buffer).
    const MAX_SIGNATURE_LEN: usize;
    /// Largest supported Merkle tree depth.
    const MAX_DEPTH: u8;
    /// Exact signature length for a tree of `depth` (used to size/validate the signature buffer).
    fn signature_len(depth: u8) -> usize;
    /// Ok(()) iff `signature` is valid for `message` at leaf `index` under `pk`.
    fn verify(pk: PqPublicKey, index: u64, message: &[u8], signature: &[u8]) -> Result<()>;
}

/// Legacy n=16 WOTS+ (feature `wots-v2`; ignores the public seed).
#[cfg(feature = "wots-v2")]
pub struct WotsV2Verifier;
#[cfg(feature = "wots-v2")]
impl PqVerifier for WotsV2Verifier {
    const MAX_SIGNATURE_LEN: usize =
        crate::wots_v2::HEADER_AND_WOTS_LEN + (crate::wots_v2::MAX_MERKLE_DEPTH as usize) * 32;
    const MAX_DEPTH: u8 = crate::wots_v2::MAX_MERKLE_DEPTH;
    fn signature_len(depth: u8) -> usize {
        crate::wots_v2::HEADER_AND_WOTS_LEN + (depth as usize) * 32
    }
    fn verify(pk: PqPublicKey, index: u64, message: &[u8], signature: &[u8]) -> Result<()> {
        if signature.len() < 2 || signature[1] != pk.depth {
            return err!(crate::VaultError::InvalidSignatureFormat);
        }
        crate::wots_v2::verify(pk.root, index, message, signature)
    }
}

/// 128-bit PQ WOTS+ with n=32, public seed and ADRS tweaks (feature `wots-v3`, default).
#[cfg(feature = "wots-v3")]
pub struct WotsV3Verifier;
#[cfg(feature = "wots-v3")]
impl PqVerifier for WotsV3Verifier {
    const MAX_SIGNATURE_LEN: usize = crate::wots_v3::MAX_SIGNATURE_LEN;
    const MAX_DEPTH: u8 = crate::wots_v3::MAX_MERKLE_DEPTH;
    fn signature_len(depth: u8) -> usize {
        crate::wots_v3::HEADER_AND_WOTS_LEN + (depth as usize) * crate::wots_v3::N
    }
    fn verify(pk: PqPublicKey, index: u64, message: &[u8], signature: &[u8]) -> Result<()> {
        crate::wots_v3::verify(pk.root, pk.seed, pk.depth, index, message, signature)
    }
}

#[cfg(all(feature = "wots-v3", not(feature = "wots-v2")))]
pub type ActiveVerifier = WotsV3Verifier;
#[cfg(all(feature = "wots-v2", not(feature = "wots-v3")))]
pub type ActiveVerifier = WotsV2Verifier;

#[cfg(all(feature = "wots-v2", feature = "wots-v3"))]
compile_error!("Enable exactly one PQ verifier feature (wots-v3 is the default).");
#[cfg(not(any(feature = "wots-v2", feature = "wots-v3")))]
compile_error!("Enable a PQ verifier feature (default: wots-v3).");

/// Minimum signature length accepted by the signature buffer (smallest header+WOTS of the active scheme).
#[cfg(all(feature = "wots-v3", not(feature = "wots-v2")))]
pub const MIN_SIGNATURE_LEN: usize = crate::wots_v3::HEADER_AND_WOTS_LEN;
#[cfg(all(feature = "wots-v2", not(feature = "wots-v3")))]
pub const MIN_SIGNATURE_LEN: usize = crate::wots_v2::HEADER_AND_WOTS_LEN;

/// Single entry point used by the program.
#[inline(never)]
pub fn verify_pq_signature(pk: PqPublicKey, index: u64, message: &[u8], signature: &[u8]) -> Result<()> {
    ActiveVerifier::verify(pk, index, message, signature)
}
