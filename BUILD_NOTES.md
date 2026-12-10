# Build / deploy notes

Toolchain: anchor-cli 1.2.2, agave/solana-cli 4.1.2, cargo 1.100.1, node 24. Program ID (Devnet):
GaKVZ4SNZTMFq9VZoucn925aHCe6mVrT4PQjHK1AoP1b.

## Cargo features (programs/stateful-vault)
- Verifier (exactly one): `wots-v3` (default, n=32 + public seed + ADRS) | `wots-v2` (legacy n=16).
- Cluster tag (exactly one): `cluster-devnet` (default) | `cluster-mainnet` | `cluster-testnet` | `cluster-localnet`.
- Local tests: `scripts/local-test.sh` (builds with cluster-localnet, then rebuilds the devnet artifact).
  Plain `anchor test` builds the devnet tag and the client will refuse (IDL CLUSTER_TAG != localnet).
- Devnet: `scripts/devnet-e2e.sh` (genesis-hash guarded).

## Signed message (message.rs, 155 B)
"PQVAULT/v2" | program_id | cluster_tag (genesis hash) | action (1 spend, 2 close) | vault_state | destination | amount u64 (0 for close) | index u64

## wots-v3 signature sizes: 2146 + 32*depth
depth 1: 2178, 4: 2274, 8: 2402, 10: 2466, 14 (max): 2594. Always via signature buffer: open (+first chunk) + 2 writes + spend/close = 4 txs (Anchor TS coder caps each chunk at 986 B).

## Rules
- Last leaf (max_signatures-1) reserved for PQ close; initialize requires max_signatures >= 2.
- close requires PQ signature over a CLOSE message binding the recipient; drains vault + VaultState rent to it.
- Vault balance is always 0 or >= rent-exempt minimum; destination must end rent-exempt.

## VaultState layout v2 (depth field)
VaultState now stores `depth: u8` (after public_seed/current_index/max_signatures, before bump). Vaults created
before this upgrade cannot be deserialized by the new program; all earlier Devnet vaults were throwaway and already closed.
initialize(root, public_seed, depth, max_sigs) enforces 1 <= depth <= 14 and 2 <= max_sigs <= 2^depth; the signature's depth byte
and total length must equal the stored depth; open_sig_buffer(total_len, first_chunk) requires total_len == signature_len(depth).

## VaultState layout v3 (hybrid)
Adds `classical_pubkey: [u8; 64]` (uncompressed secp256k1 X||Y) after `depth`, before `bump`. initialize takes it as the last argument
(all-zero rejected with InvalidClassicalKey). spend/close/spend_from_buffer/close_from_buffer take a trailing `classical_sig: [u8; 65]`
(r||s||recovery_id, low-s) over SHA-256 of the same 155-byte message; classical.rs verifies it with secp256k1_recover BEFORE the PQ check.
New errors: InvalidClassicalSignature (6015), InvalidClassicalKey (6016). Earlier Devnet vaults are incompatible (all were throwaway).
Key derivation (app/src/classical.ts): sk = SHA-256("PQVAULT_SECP256K1_V1" || masterSeed || counter_u8), counter 0.. until a valid scalar.
Devnet upgrade (same program ID): see deploy-devnet-v5.log; e2e: test-results-devnet-v5.json / e2e-devnet-v5.log.

## VaultState layout v4 (classical modes)
Adds `classical_kind: ClassicalKind { Secp256k1, Ed25519Owner }` after `classical_pubkey`, before `bump`.
initialize(root, public_seed, depth, max_sigs, classical_kind, classical_pubkey) with separate `payer` and `owner` signers;
Ed25519Owner requires an all-zero classical_pubkey. spend/close/spend_from_buffer/close_from_buffer take `classical_sig: Option<[u8; 65]>`
and an optional `owner` signer account (required, == VaultState.owner, for Ed25519Owner). New errors: OwnerSignatureRequired (6017),
UnexpectedClassicalSignature (6018). Earlier Devnet vaults are incompatible (all throwaway and closed).
Client: separate PQ / secp256k1 seeds by default (fromSeeds / backup / fromBackup), one-time-key guard (index-guard.ts),
blockhash-expiry based confirmation with safe re-send. Program size 238,224 B (program data auto-extended by 10,240 B).
Devnet upgrade tx: see deploy-devnet-v6.log. e2e: test-results-devnet-v6.json / e2e-devnet-v6.log. The first e2e attempt after
the upgrade hit Devnet confirmation timeouts (30 s fixed timeout in the old send path); the client now confirms against
lastValidBlockHeight, and the recorded run passed fully (3/3 suites, 31 expected rejections).
