//! Classical (non-PQ) half of the hybrid authorization, chosen per vault
//! (`VaultState.classical_kind`):
//!
//! * `Secp256k1`: ECDSA over secp256k1 (below), a 65-byte signature over the
//!   canonical message, ~25k CU. Mirrors the Bitcoin hybrid demo.
//! * `Ed25519Owner`: the vault owner's Ed25519 key must be a signer of the
//!   spend/close transaction. Solana's runtime already verified that signature
//!   (it covers the whole transaction, including amount, destination and index),
//!   so this costs no extra bytes and no extra CU. The owner key should be a
//!   dedicated key, distinct from the fee payer / relayer.
//!
//! Secp256k1 details:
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
use crate::{ClassicalKind, VaultError, VaultState};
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

/// Classical half of the hybrid check for `vault_state` (called before the PQ check).
pub fn authorize(
    vault_state: &VaultState,
    owner: Option<&Signer<'_>>,
    message: &[u8],
    classical_sig: Option<&[u8; CLASSICAL_SIG_LEN]>,
) -> Result<()> {
    match vault_state.classical_kind {
        ClassicalKind::Secp256k1 => {
            let sig = classical_sig.ok_or(error!(VaultError::InvalidClassicalSignature))?;
            verify(&vault_state.classical_pubkey, message, sig)
        }
        ClassicalKind::Ed25519Owner => {
            require!(classical_sig.is_none(), VaultError::UnexpectedClassicalSignature);
            let o = owner.ok_or(error!(VaultError::OwnerSignatureRequired))?;
            require!(o.is_signer && o.key() == vault_state.owner, VaultError::OwnerSignatureRequired);
            Ok(())
        }
    }
}
