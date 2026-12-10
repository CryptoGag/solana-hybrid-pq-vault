//! Classical (non-PQ) half of the hybrid authorization: secp256k1 ECDSA.
//!
//! Every spend/close must carry BOTH a PQ signature (see `verifier.rs`, pluggable)
//! AND a secp256k1 signature over the same canonical message (`message.rs`), so
//! funds stay safe if EITHER scheme is broken. This module is deliberately
//! independent of `PqVerifier`.
//!
//! Scheme: ECDSA over secp256k1 on SHA-256(message), 65-byte recoverable signature
//! `r(32) || s(32) || recovery_id(1)`. The program recovers the public key with the
//! `sol_secp256k1_recover` syscall (~25k CU, no instruction introspection) and
//! compares it to the 64-byte uncompressed key (X||Y, no 0x04 prefix) stored in
//! `VaultState.classical_pubkey`. The syscall rejects high-s (malleable) signatures.
//!
//! Replay protection does not depend on this signature: the message contains the
//! one-time PQ leaf index, which the program increments on every use.
//!
//! Possible extension: secp256r1/P-256 or P-521 (as in the Bitcoin SHRINCS demo)
//! through the native precompile + instruction introspection, behind a new feature.

use crate::pq_hash::hashv;
use anchor_lang::prelude::*;

pub const CLASSICAL_PUBKEY_LEN: usize = 64;
pub const CLASSICAL_SIG_LEN: usize = 65;

/// Verify `sig` (r||s||recovery_id) over SHA-256(`message`) against `pubkey`.
pub fn verify(pubkey: &[u8; CLASSICAL_PUBKEY_LEN], message: &[u8], sig: &[u8; CLASSICAL_SIG_LEN]) -> Result<()> {
    let digest = hashv(&[message]);
    let recovery_id = sig[64];
    require!(recovery_id <= 1, crate::VaultError::InvalidClassicalSignature);
    let recovered = solana_secp256k1_recover::secp256k1_recover(&digest, recovery_id, &sig[..64])
        .map_err(|_| error!(crate::VaultError::InvalidClassicalSignature))?;
    require!(
        recovered.to_bytes() == *pubkey,
        crate::VaultError::InvalidClassicalSignature
    );
    Ok(())
}
