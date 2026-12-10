//! SHA-256 helper. On-chain (target_os = "solana") `solana_sha256_hasher::hashv`
//! uses the `sol_sha256` syscall, which is far cheaper in compute units than a
//! software SHA-256 (the previous `sha2` crate). Off-chain it falls back to a
//! software implementation producing identical digests.

#[inline(always)]
pub fn hashv(parts: &[&[u8]]) -> [u8; 32] {
    solana_sha256_hasher::hashv(parts).to_bytes()
}
