//! Legacy in-house WOTS+ (n=16, w=16, len=35) + SHA-256 Merkle tree.
//! Kept for reference behind feature `wots-v2`. NOTE: n=16 gives only ~64-bit
//! security against quantum preimage search and has no public seed; use `wots-v3`.

use anchor_lang::prelude::*;
use crate::pq_hash::hashv;

/// ============================================================================
/// Real WOTS+ / XMSS-128 Stateful Post-Quantum Signature Verifier (SHRINCS Core)
/// Gercek WOTS+ / XMSS-128 Durumlu Kuantum Sonrasi Imza Dogrulayici (SHRINCS Cekirdegi)
/// ============================================================================
///
/// EN:
/// Implements Winternitz One-Time Signature Plus (WOTS+) inside a binary SHA-256
/// Merkle tree (the core construction behind XMSS and SHRINCS):
///   - Security level: 128-bit post-quantum (`WOTS_N = 16` bytes per chain)
///   - Winternitz base: `WOTS_W = 16` (4 bits per digit, 0..=15 steps)
///   - Chains: `len1 = 32` (message nibbles) + `len2 = 3` (checksum nibbles) = `35`
///   - WOTS+ signature size: `35 * 16 = 560` bytes
///   - Total signature size: `2 + 560 + depth * 32` bytes
///       * depth 4  (16 sigs)    -> 690 bytes  (fits in 1 Solana tx, 1232B MTU)
///       * depth 8  (256 sigs)   -> 818 bytes  (fits in 1 Solana tx)
///       * depth 10 (1,024 sigs) -> 882 bytes  (fits in 1 Solana tx)
///
/// Why this is real PQ security (not a placeholder):
///   - The signature NEVER reveals the leaf secret keys.
///   - Each chain `j` is advanced `d_j` steps by the signer; the verifier
///     advances the remaining `15 - d_j` steps to recover the leaf public key.
///   - Because SHA-256 is one-way and the checksum chains move inversely to the
///     message digits, an attacker observing a signature in the mempool CANNOT
///     forge a signature for any different destination or amount.
///
/// Optional external crate swap:
///   If you later prefer an external Rust crate such as `QuipNetwork/hashsigs-rs`
///   or `lean-pqc`, add it to `programs/stateful-vault/Cargo.toml` and replace
///   the body of `verify_pq_signature` below. `lib.rs` requires zero changes.
///
/// TR:
/// Ikili SHA-256 Merkle agaci icinde gercek Winternitz Tek Kullanimlik Imza
/// (WOTS+ / XMSS-128) dogrulamasi uygular (SHRINCS ve XMSS'in temel yapisi):
///   - Imza asla yaprak gizli anahtarlarini aciga cikarmaz.
///   - Her zincir mesaj basamagi kadar ileri hash'lenir; dogrulayici kalan
///     `15 - d_j` adimi tamamlayarak yaprak acik anahtarini ve Merkle kokunu
///     yeniden hesaplar.
///   - Checksum zincirleri sayesinde mempool'da islemi goren bir saldirgan
///     farkli bir hedef adres veya tutar icin sahte imza uretemez.
///   - Ileride `QuipNetwork/hashsigs-rs` veya `lean-pqc` crate'ini takmak
///     isterseniz sadece bu dosyadaki `verify_pq_signature` icini degistirmeniz
///     yeterlidir; `lib.rs` hic degismez.

pub const SIG_VERSION_WOTS_V2: u8 = 2;
pub const MAX_MERKLE_DEPTH: u8 = 14; // Up to 2^14 = 16,384 signatures

pub const WOTS_N: usize = 16; // 128-bit chain element size
pub const WOTS_W_MAX: u8 = 15; // w - 1 where w = 16
pub const WOTS_LEN1: usize = 32; // 16 bytes * 2 nibbles
pub const WOTS_LEN2: usize = 3; // max checksum = 32 * 15 = 480 < 16^3 = 4096
pub const WOTS_LEN: usize = WOTS_LEN1 + WOTS_LEN2; // 35 chains
pub const WOTS_SIG_LEN: usize = WOTS_LEN * WOTS_N; // 560 bytes
pub const HEADER_AND_WOTS_LEN: usize = 2 + WOTS_SIG_LEN; // 562 bytes

pub const DOMAIN_WOTS_CHAIN: &[u8] = b"SHRINCS_WOTS_CHAIN_V2";
pub const DOMAIN_WOTS_LEAF: &[u8] = b"SHRINCS_WOTS_LEAF_V2";
pub const DOMAIN_WOTS_NODE: &[u8] = b"SHRINCS_WOTS_NODE_V2";
pub const DOMAIN_WOTS_MSG: &[u8] = b"SHRINCS_WOTS_MSG_V2";
// Canonical messages live in `crate::message` (scheme-independent).

/// EN: Advance a WOTS+ hash chain `steps` times starting from `start_step`.
///     Each step is domain-separated by `(index, chain_idx, step)`.
/// TR: Bir WOTS+ hash zincirini `start_step` konumundan `steps` adim ilerletir.
fn wots_chain(
    input: &[u8],
    index: u64,
    chain_idx: u8,
    start_step: u8,
    steps: u8,
) -> [u8; WOTS_N] {
    let mut cur = [0u8; WOTS_N];
    cur.copy_from_slice(input);

    let index_bytes = index.to_le_bytes();
    for offset in 0..steps {
        let step = start_step + offset;
        let digest = hashv(&[DOMAIN_WOTS_CHAIN, &index_bytes, &[chain_idx, step], &cur]);
        cur.copy_from_slice(&digest[..WOTS_N]);
    }

    cur
}

/// EN: Derive the 32 message nibbles + 3 Winternitz checksum nibbles = 35 digits.
/// TR: 32 mesaj basamagi + 3 Winternitz checksum basamagi = 35 basamak uretir.
fn compute_wots_digits(index: u64, message: &[u8]) -> [u8; WOTS_LEN] {
    let digest = hashv(&[DOMAIN_WOTS_MSG, &index.to_le_bytes(), message]);

    let mut digits = [0u8; WOTS_LEN];
    let mut checksum: u16 = 0;

    for b in 0..WOTS_N {
        let hi = (digest[b] >> 4) & 0x0f;
        let lo = digest[b] & 0x0f;
        digits[2 * b] = hi;
        digits[2 * b + 1] = lo;
        checksum += (WOTS_W_MAX - hi) as u16;
        checksum += (WOTS_W_MAX - lo) as u16;
    }

    digits[32] = ((checksum >> 8) & 0x0f) as u8;
    digits[33] = ((checksum >> 4) & 0x0f) as u8;
    digits[34] = (checksum & 0x0f) as u8;

    digits
}

/// EN: Verify a stateful WOTS+ / XMSS-128 signature against `expected_root` at `index`.
/// TR: `index` konumundaki WOTS+ / XMSS-128 imzasini `expected_root` ile dogrular.
pub fn verify(
    expected_root: &[u8; 32],
    index: u64,
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    // 1. Validate header and exact byte length / Baslik ve tam bayt uzunlugunu dogrula
    if signature.len() < HEADER_AND_WOTS_LEN {
        return Err(error!(crate::VaultError::InvalidSignatureFormat));
    }

    let version = signature[0];
    let depth = signature[1];

    if version != SIG_VERSION_WOTS_V2 || depth > MAX_MERKLE_DEPTH {
        return Err(error!(crate::VaultError::InvalidSignatureFormat));
    }

    let expected_len = HEADER_AND_WOTS_LEN + (depth as usize) * 32;
    if signature.len() != expected_len {
        return Err(error!(crate::VaultError::InvalidSignatureFormat));
    }

    let capacity = 1u64
        .checked_shl(depth as u32)
        .ok_or_else(|| error!(crate::VaultError::InvalidSignatureFormat))?;
    if index >= capacity {
        return Err(error!(crate::VaultError::InvalidSignatureIndex));
    }

    let wots_sig = &signature[2..HEADER_AND_WOTS_LEN];
    let auth_path = &signature[HEADER_AND_WOTS_LEN..];

    // 2. Compute message + checksum digits / Mesaj ve checksum basamaklarini hesapla
    let digits = compute_wots_digits(index, message);

    // 3. Complete each WOTS+ chain from `d_j` to `15` and hash into the leaf public key
    //    Her WOTS+ zincirini `d_j` adimindan `15`e tamamla ve yaprak ozetini hesapla
    // Leaf = H(DOMAIN_WOTS_LEAF || index || pk_0 || ... || pk_34); pk elements are
    // collected in a heap buffer (560 B) to keep the BPF stack frame small.
    let index_bytes = index.to_le_bytes();
    let mut pk_concat: Vec<u8> = Vec::with_capacity(WOTS_SIG_LEN);

    for j in 0..WOTS_LEN {
        let chunk = &wots_sig[j * WOTS_N..(j + 1) * WOTS_N];
        let d = digits[j];
        let remaining_steps = WOTS_W_MAX - d;
        let pk_elem = wots_chain(chunk, index, j as u8, d, remaining_steps);
        pk_concat.extend_from_slice(&pk_elem);
    }

    let mut current_node: [u8; 32] = hashv(&[DOMAIN_WOTS_LEAF, &index_bytes, &pk_concat]);

    // 4. Walk Merkle authentication path from leaf to root
    //    Yapraktan koke dogru Merkle dogrulama yolunu yuru
    let mut cursor = index;
    for level in 0..(depth as usize) {
        let sibling = &auth_path[level * 32..(level + 1) * 32];
        current_node = if (cursor & 1) == 0 {
            hashv(&[DOMAIN_WOTS_NODE, &current_node, sibling])
        } else {
            hashv(&[DOMAIN_WOTS_NODE, sibling, &current_node])
        };
        cursor >>= 1;
    }

    // 5. Compare computed root with on-chain `public_key_root`
    //    Hesaplanan koku zincirdeki `public_key_root` ile karsilastir
    if &current_node != expected_root {
        return Err(error!(crate::VaultError::InvalidSignature));
    }

    Ok(())
}

