# Stateful Hybrid Post-Quantum Vault for Solana

Repository: <https://github.com/CryptoGag/solana-hybrid-pq-vault> · Author: [CryptoGag](https://github.com/CryptoGag)

**Inspiration:** hybrid post-quantum work on Bitcoin, such as Rob Hamilton's [SHRINCS + secp256k1 Ledger demo](https://x.com/Rob1Ham/status/2130788580956180856), as context for combining a hash-based PQ signature with a classical one. This project is an independent Solana implementation.

A Solana (Anchor) program that holds SOL in a PDA vault which can only be spent or closed with **two independent signatures over the same message**:

1. a **post-quantum, hash-based** signature (WOTS+ one-time keys under a Merkle tree, XMSS-style, called `wots-v3`), and
2. a **classical secp256k1** ECDSA signature, verified on-chain with the `secp256k1_recover` syscall.

Both must be valid. If a quantum computer breaks secp256k1, the PQ half still protects the funds; if the new PQ code turns out to have a bug, the classical half still protects them. The program is **stateful**: the next unused one-time leaf (`current_index`) lives on-chain, so a wallet can be restored from a single 32-byte master seed plus one account read.

> **WARNING: experimental, unaudited, custom cryptography. Devnet only. Do NOT put mainnet funds in it.** See [Security caveats](#security-caveats).

- **Devnet program ID:** [`GaKVZ4SNZTMFq9VZoucn925aHCe6mVrT4PQjHK1AoP1b`](https://explorer.solana.com/address/GaKVZ4SNZTMFq9VZoucn925aHCe6mVrT4PQjHK1AoP1b?cluster=devnet)
- Anchor 1.2.2, Agave/Solana CLI 4.1.2, TypeScript client (`@coral-xyz/anchor`, `@noble/curves`)
- License: MIT (see `LICENSE`)

## Design

### Authorization = PQ AND classical

`spend` and `close` (both the single-transaction and the signature-buffer paths) run, in order:

1. rebuild the canonical message on-chain (the caller cannot supply it),
2. check `index == current_index` (strict replay / skip-ahead protection) and that the last leaf is only used for `close`,
3. **classical check** (`classical.rs`): `secp256k1_recover(SHA-256(message), sig)` must equal the 64-byte public key stored in `VaultState`,
4. **PQ check** (`verifier.rs` / `wots_v3.rs`): the WOTS+ signature plus Merkle authentication path must hash to the stored root,
5. rent-exemption rules, then the transfer and `current_index += 1`.

The classical check lives in its own module, outside the `PqVerifier` trait, so the PQ scheme stays pluggable (Cargo features `wots-v3` default, `wots-v2` legacy). Replay protection comes from the PQ index inside the signed message, not from the classical signature.

### Signed message (155 bytes, `message.rs`)

```
"PQVAULT/v2"  (10)   version / domain string
program_id    (32)   this program
cluster_tag   (32)   genesis hash of the target cluster (compile-time Cargo feature)
action        (1)    1 = spend, 2 = close
vault_state   (32)   the VaultState PDA
destination   (32)   recipient (close: where everything goes)
amount        (8)    u64 LE (0 for close)
index         (8)    u64 LE, the one-time leaf index
```

The same bytes are signed by both schemes. The PQ scheme signs the message directly (hashed internally); the classical scheme signs `SHA-256(message)`. A signature made for another cluster, program, destination, amount, action or index is rejected.

### PQ scheme: `wots-v3`

- WOTS+ with n = 32 bytes, w = 16, 67 chains; tweakable hash `SHA-256(public_seed || ADRS || x)` (hash-chain / tree addressing, multi-target protection).
- Merkle tree of depth 1..14 (up to 2^depth one-time keys). `depth` and `max_signatures <= 2^depth` are committed at `initialize` and enforced on every signature.
- The last leaf is reserved for `close`, so `max_signatures >= 2`.
- State is **one-time**: reusing a leaf index is impossible on-chain (`current_index` only grows) and must be avoided off-chain (the client only signs the index it just read).

### Classical scheme: secp256k1

- ECDSA, 65-byte recoverable signature `r || s || recovery_id`, **low-s** (the syscall rejects high-s), over `SHA-256(message)`.
- Public key stored in `VaultState` as 64-byte uncompressed `X || Y`.
- The 65-byte signature is an instruction argument of the final `spend`/`close` transaction (not in the buffer).

### Key derivation (one seed restores everything)

```
PQ keys   : SHA-256("PQVAULT_WOTS3_SK" / "PQVAULT_WOTS3_PUBSEED" || masterSeed || ...)   (see app/src/pq-signer.ts)
secp256k1 : sk = SHA-256("PQVAULT_SECP256K1_V1" || masterSeed || counter_u8)
            counter = 0, 1, ... until sk is a valid scalar in [1, n-1]       (see app/src/classical.ts)
```

The domain tags differ, so the two keys are independent, yet a single 32-byte backup restores both plus `current_index` is read from chain.

### Accounts and instructions

| Account | Seeds |
| --- | --- |
| `VaultState` | `["vault_state", owner]` — owner, PQ root, public seed, `current_index`, `max_signatures`, `depth`, `classical_pubkey[64]`, bumps (layout v3) |
| `Vault` | `["vault", vault_state]` — system-owned PDA holding the SOL |
| `SigBuffer` | `["sig_buffer", vault_state, payer]` — 2594-byte scratch account for the PQ signature |

`initialize(root, public_seed, depth, max_sigs, classical_pubkey)`, `deposit(amount)`, `open_sig_buffer(total_len, first_chunk)`, `write_sig_buffer(offset, chunk)`, `spend(amount, index, signature, classical_sig)`, `spend_from_buffer(amount, index, classical_sig)`, `close(index, signature, classical_sig)`, `close_from_buffer(index, classical_sig)`, `close_sig_buffer()`.

Rent rules: the vault balance is always 0 or at least the rent-exempt minimum; the destination must end rent-exempt. `close` drains the vault and the VaultState rent to the destination.

## Sizes

| Item | Bytes |
| --- | --- |
| PQ public key (root + public seed + depth) | 32 + 32 + 1 |
| secp256k1 public key (stored) | 64 |
| secp256k1 signature | 65 |
| Canonical message | 155 |
| WOTS+ v3 signature | `2146 + 32 * depth` |
| ...depth 4 / 10 / 14 | 2274 / 2466 / 2594 |

A PQ signature does not fit in one 1232-byte transaction, so the client uses the signature buffer: `open_sig_buffer` (carries the first chunk) + 2 writes + `spend_from_buffer`/`close_from_buffer` = **4 transactions** per spend or close.

## Compute units (measured on Devnet, full run `test-results-devnet-v5.json`)

| Step | CU |
| --- | --- |
| `initialize` (depth 4 / 10) | 16,640 / 21,140 |
| `open_sig_buffer` / `write_sig_buffer` | 8,620 / 3,877 |
| `spend_from_buffer` depth 4 (hybrid) | ~118,400 |
| `spend_from_buffer` depth 10 (hybrid) | ~131,900 |
| `close` from buffer, depth 4 / 10 (hybrid) | ~120,000 / ~126,100 |

The classical half (`secp256k1_recover` + SHA-256) adds roughly 25k CU on top of the PQ-only version (~95–110k CU). All steps fit comfortably in the default 200k per-instruction budget.

## Build, test, deploy

Prerequisites: Rust, Solana/Agave CLI 4.1.x (`cargo-build-sbf`), Anchor CLI 1.2.2, Node 20+ and pnpm.

```bash
anchor build                       # Anchor program (Rust -> SBF)
(cd app && pnpm install)           # TS client deps (pnpm-lock.yaml is in app/)

# Pure-TypeScript simulator + spec tests (no validator needed)
(cd app && npx tsx --test tests/stateful-vault.spec.ts)
(cd app && npx tsx src/demo-simulation.ts)

# Program + on-chain tests on a local validator.
# The cluster tag is compiled in, so this builds with --features cluster-localnet and then rebuilds the devnet artifact.
bash scripts/local-test.sh

# Devnet: needs a funded keypair at ~/.config/solana/id.json (Devnet SOL only!)
solana config set --url devnet
bash scripts/devnet-e2e.sh          # build, deploy, run the full on-chain flow; checks the genesis hash first
```

Cargo features (exactly one of each group): verifier `wots-v3` (default) | `wots-v2`; cluster `cluster-devnet` (default) | `cluster-mainnet` | `cluster-testnet` | `cluster-localnet`. The IDL exports `CLUSTER_TAG` and the TS client refuses to sign if it differs from the cluster it is talking to.

The program keypair (`target/deploy/*-keypair.json`) and wallet keypairs are **never** committed (see `.gitignore`). Generate your own program ID with `anchor keys sync` if you fork this.

## Tests

- **Spec/simulator tests** (7): determinism, secp256k1 half, full lifecycle, hybrid negatives, replay / skip-ahead / front-running / cross-domain, depth rules, reserved last leaf + rent edge cases.
- **On-chain tests** (localnet and Devnet), including the required hybrid negatives:
  - valid PQ signature + bad classical signature -> `InvalidClassicalSignature`
  - valid classical signature + bad PQ signature -> `InvalidSignature`
  - classical signature over a different message -> `InvalidClassicalSignature`
  - plus replay, skip-ahead, destination substitution, cross-cluster, cross-program, wrong auth-path length / depth, rent edge cases, Ed25519-only close.

## Security caveats

- **Custom, unaudited cryptography.** The WOTS+/Merkle construction, the tweakable-hash addressing and the on-chain verifier are implemented from scratch and have had no independent review. Do not rely on them for real value.
- **Devnet only.** The deployed program is a demo. Do not use it, or a fork of it, with mainnet funds. The cluster tag is compiled in, so a Devnet build cannot be replayed on mainnet, but that is not an audit.
- **Statefulness is dangerous.** Signing two different messages with the same one-time leaf leaks key material. The on-chain counter prevents reuse on-chain; your signer must never reuse an index (e.g. after restoring an old backup or running two signers).
- **Both keys come from one seed.** Whoever steals the seed gets both halves; the hybrid protects against *algorithmic* breaks, not against seed theft. Keep the seed offline.
- **No proof-of-possession at `initialize`.** Only a non-zero classical key is required. If a client registers a wrong classical key (not derived from the seed), the vault cannot be spent. Always derive it with the provided client.
- **secp256k1 is classical.** It adds nothing against a quantum attacker; its job is to cover a break of the new PQ code. P-256/P-521 (as in some hybrid designs) are not implemented.
- The buffer account is addressed by `(vault_state, payer)`; a malicious payer can only waste their own rent, but review it before reuse.
- Low-s is enforced by the syscall; malleable (high-s) signatures are rejected.

## Repository layout

```
programs/stateful-vault/src/   Anchor program: lib.rs, classical.rs, verifier.rs, wots_v3.rs, wots_v2.rs, message.rs, pq_hash.rs
app/src/                       TS client, signer (pq-signer.ts, classical.ts), simulator, demos
app/tests/                     spec tests (simulator) and on-chain tests (localnet / Devnet)
scripts/                       local-test.sh, devnet-e2e.sh
BUILD_NOTES.md                 build notes and layout history
test-results-*.json            recorded Devnet / localnet runs (public keys and tx signatures only)
```

