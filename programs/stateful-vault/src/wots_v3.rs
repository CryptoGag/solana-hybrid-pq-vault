//! WOTS+ / XMSS-style stateful signature, 128-bit post-quantum (feature `wots-v3`).
//!
//! Parameters: n = 32 bytes (SHA-256, 256-bit; ~128-bit vs. Grover), w = 16,
//! len1 = 64, len2 = 3, len = 67 chains.  Signature layout:
//!   [version = 3][depth][67 * 32 WOTS chain values][depth * 32 auth path]
//!   = 2146 + 32 * depth bytes  (depth 4: 2274, 8: 2402, 10: 2466, 14: 2594).
//!
//! Multi-target protection (SPHINCS+/XMSS "simple" tweakable hash):
//!   every hash is  T(seed, ADRS, x) = SHA-256(public_seed || ADRS || x)
//! where `public_seed` is a per-key random 32-byte value stored on-chain next
//! to the root, and ADRS (32 bytes) uniquely identifies the position of the hash
//! (type, leaf index, chain, step, tree height, tree index). An attacker
//! therefore cannot amortise a preimage search across chains, leaves or keys.
//!
//!   ADRS = type:u32be | 0:u32 | leaf:u64be | chain:u32be | step:u32be
//!          | tree_height:u32be | tree_index:u32be
//!   types: 0 = WOTS chain step, 1 = WOTS pk compression, 2 = Merkle node,
//!          3 = message digest
//!
//! Message digest: T(seed, ADRS(type 3, leaf), root || message).
//! All hashing uses the `sol_sha256` syscall via `pq_hash::hashv`.

use crate::pq_hash::hashv;
use anchor_lang::prelude::*;

pub const SIG_VERSION_WOTS_V3: u8 = 3;
pub const MAX_MERKLE_DEPTH: u8 = 14;
pub const N: usize = 32;
pub const W_MAX: u8 = 15;
pub const LEN1: usize = 64;
pub const LEN2: usize = 3;
pub const LEN: usize = LEN1 + LEN2; // 67
pub const WOTS_SIG_LEN: usize = LEN * N; // 2144
pub const HEADER_AND_WOTS_LEN: usize = 2 + WOTS_SIG_LEN; // 2146
pub const MAX_SIGNATURE_LEN: usize = HEADER_AND_WOTS_LEN + (MAX_MERKLE_DEPTH as usize) * N; // 2594

pub const ADRS_WOTS_HASH: u32 = 0;
pub const ADRS_WOTS_PK: u32 = 1;
pub const ADRS_TREE: u32 = 2;
pub const ADRS_MSG: u32 = 3;

#[inline(always)]
fn adrs(kind: u32, leaf: u64, chain: u32, step: u32, height: u32, tree_index: u32) -> [u8; 32] {
    let mut a = [0u8; 32];
    a[0..4].copy_from_slice(&kind.to_be_bytes());
    a[8..16].copy_from_slice(&leaf.to_be_bytes());
    a[16..20].copy_from_slice(&chain.to_be_bytes());
    a[20..24].copy_from_slice(&step.to_be_bytes());
    a[24..28].copy_from_slice(&height.to_be_bytes());
    a[28..32].copy_from_slice(&tree_index.to_be_bytes());
    a
}

fn chain(seed: &[u8; 32], x: &[u8], leaf: u64, chain_idx: u32, start: u8, steps: u8) -> [u8; N] {
    let mut cur = [0u8; N];
    cur.copy_from_slice(x);
    let mut a = adrs(ADRS_WOTS_HASH, leaf, chain_idx, 0, 0, 0);
    for s in start..start + steps {
        a[20..24].copy_from_slice(&(s as u32).to_be_bytes());
        cur = hashv(&[seed, &a, &cur]);
    }
    cur
}

fn digits(seed: &[u8; 32], root: &[u8; 32], leaf: u64, message: &[u8]) -> [u8; LEN] {
    let a = adrs(ADRS_MSG, leaf, 0, 0, 0, 0);
    let digest = hashv(&[seed, &a, root, message]);
    let mut d = [0u8; LEN];
    let mut checksum: u32 = 0;
    for i in 0..N {
        d[2 * i] = digest[i] >> 4;
        d[2 * i + 1] = digest[i] & 0x0f;
        checksum += (W_MAX - d[2 * i]) as u32 + (W_MAX - d[2 * i + 1]) as u32;
    }
    // checksum <= 64 * 15 = 960 < 16^3
    d[64] = ((checksum >> 8) & 0x0f) as u8;
    d[65] = ((checksum >> 4) & 0x0f) as u8;
    d[66] = (checksum & 0x0f) as u8;
    d
}

/// Verify a WOTS+ v3 signature of `message` at leaf `index` under (root, seed).
pub fn verify(root: &[u8; 32], seed: &[u8; 32], expected_depth: u8, index: u64, message: &[u8], signature: &[u8]) -> Result<()> {
    if signature.len() < HEADER_AND_WOTS_LEN || signature[0] != SIG_VERSION_WOTS_V3 {
        return err!(crate::VaultError::InvalidSignatureFormat);
    }
    // The auth-path length is dictated by the depth stored on-chain, never by the signer.
    let depth = signature[1];
    if depth != expected_depth
        || depth == 0
        || depth > MAX_MERKLE_DEPTH
        || signature.len() != HEADER_AND_WOTS_LEN + (depth as usize) * N
    {
        return err!(crate::VaultError::InvalidSignatureFormat);
    }
    if index >= (1u64 << depth) {
        return err!(crate::VaultError::InvalidSignatureIndex);
    }

    let wots = &signature[2..HEADER_AND_WOTS_LEN];
    let auth = &signature[HEADER_AND_WOTS_LEN..];
    let d = digits(seed, root, index, message);

    // Complete each chain d_j -> 15; collect pk elements on the heap (2144 B).
    let mut pk: Vec<u8> = Vec::with_capacity(WOTS_SIG_LEN);
    for j in 0..LEN {
        let x = &wots[j * N..(j + 1) * N];
        pk.extend_from_slice(&chain(seed, x, index, j as u32, d[j], W_MAX - d[j]));
    }
    let leaf_adrs = adrs(ADRS_WOTS_PK, index, 0, 0, 0, 0);
    let mut node = hashv(&[seed, &leaf_adrs, &pk]);

    let mut cursor = index;
    for level in 0..(depth as usize) {
        let sibling = &auth[level * N..(level + 1) * N];
        let parent_index = (cursor >> 1) as u32;
        let a = adrs(ADRS_TREE, 0, 0, 0, (level + 1) as u32, parent_index);
        node = if cursor & 1 == 0 {
            hashv(&[seed, &a, &node, sibling])
        } else {
            hashv(&[seed, &a, sibling, &node])
        };
        cursor >>= 1;
    }

    if &node != root {
        return err!(crate::VaultError::InvalidSignature);
    }
    Ok(())
}
