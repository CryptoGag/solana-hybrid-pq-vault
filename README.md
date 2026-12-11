# Stateful Hybrid Post-Quantum Vault for Solana

Repository: <https://github.com/CryptoGag/solana-hybrid-pq-vault> · Author: [CryptoGag](https://github.com/CryptoGag)

**Inspiration:** hybrid post-quantum work on Bitcoin, such as Rob Hamilton's [SHRINCS + secp256k1 Ledger demo](https://x.com/Rob1Ham/status/2130788580956180856), as context for combining a hash-based PQ signature with a classical one. This project is an independent Solana implementation.

A Solana (Anchor) program that holds SOL in a PDA vault which can only be spent or closed with **two independent authorizations**:

1. a **post-quantum, hash-based** signature (WOTS+ one-time keys under a Merkle tree, XMSS-style, called `wots-v3`), and
2. a **classical** half, chosen per vault at `initialize`:
   - `Ed25519Owner` (recommended on Solana): the vault owner's Ed25519 key must co-sign the spend/close transaction. No extra signature bytes, ~25-35k CU cheaper.
   - `Secp256k1`: a secp256k1 ECDSA signature over the same canonical message, verified with the `secp256k1_recover` syscall (mirrors the Bitcoin hybrid demo).

Both halves must be valid. If a quantum computer breaks the classical scheme, the PQ half still protects the funds; if the new PQ code turns out to have a bug, the classical half still protects them. The program is **stateful**: the next unused one-time leaf (`current_index`) lives on-chain, so a wallet can be restored from its seed(s) plus one account read.

> **WARNING: experimental, unaudited, custom cryptography. Devnet only. Do NOT put mainnet funds in it.** See [Security model & limitations](#security-model--limitations).

- **Devnet program ID:** [`GaKVZ4SNZTMFq9VZoucn925aHCe6mVrT4PQjHK1AoP1b`](https://explorer.solana.com/address/GaKVZ4SNZTMFq9VZoucn925aHCe6mVrT4PQjHK1AoP1b?cluster=devnet)
- Anchor 1.2.2, Agave/Solana CLI 4.1.2, TypeScript client (`@anchor-lang/core`, `@noble/curves`)
- License: MIT (see `LICENSE`)
- **Devnet deployment is immutable (upgrade authority removed)**, tx: [56WQ2MeeRfiCKv65fh8mPRGJ83Lg7uUGAKdESjRZRAq2s24X6LGKTG3tFAyfJdq5rztYue9oKbu7ZV93KsDBciYe](https://explorer.solana.com/tx/56WQ2MeeRfiCKv65fh8mPRGJ83Lg7uUGAKdESjRZRAq2s24X6LGKTG3tFAyfJdq5rztYue9oKbu7ZV93KsDBciYe?cluster=devnet). Verify:

  ```bash
  solana program show GaKVZ4SNZTMFq9VZoucn925aHCe6mVrT4PQjHK1AoP1b -u devnet   # Authority: none
  ```

## Design

### Authorization = PQ AND classical

`spend` and `close` (both the single-transaction and the signature-buffer paths) run, in order:

1. rebuild the canonical message on-chain (the caller cannot supply it),
2. check `index == current_index` (strict replay / skip-ahead protection) and that the last leaf is only used for `close`,
3. **classical check** (`classical.rs`), by `VaultState.classical_kind`:
   - `Secp256k1`: `secp256k1_recover(SHA-256(message), sig)` must equal the 64-byte public key stored in `VaultState`;
   - `Ed25519Owner`: the optional `owner` account must be present, equal `VaultState.owner` and be a transaction signer (no secp256k1 signature may be passed),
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

In Secp256k1 mode the same bytes are signed by both schemes; in Ed25519Owner mode the owner's transaction signature covers the instruction carrying them. The PQ scheme signs the message directly (hashed internally); the classical scheme signs `SHA-256(message)`. A signature made for another cluster, program, destination, amount, action or index is rejected.

### PQ scheme: `wots-v3`

- WOTS+ with n = 32 bytes, w = 16, 67 chains; tweakable hash `SHA-256(public_seed || ADRS || x)` (hash-chain / tree addressing, multi-target protection).
- Merkle tree of depth 1..14 (up to 2^depth one-time keys). `depth` and `max_signatures <= 2^depth` are committed at `initialize` and enforced on every signature.
- The last leaf is reserved for `close`, so `max_signatures >= 2`.
- State is **one-time**: reusing a leaf index is impossible on-chain (`current_index` only grows) and must be avoided off-chain (the client only signs the index it just read).

### Classical half, option A: Ed25519Owner (recommended)

- The owner is a dedicated Ed25519 keypair (ideally not the fee payer; a relayer or any wallet can pay fees and buffer rent).
- The Solana runtime verifies the owner's transaction signature, which covers the whole transaction (amount, destination, index), so the program only checks that `owner` signed. No extra bytes, no extra CU.
- `classical_pubkey` is stored as all zero; `classical_sig` must be `None`.

### Classical half, option B: secp256k1

- ECDSA, 65-byte recoverable signature `r || s || recovery_id`, **low-s** (the syscall rejects high-s), over `SHA-256(message)`.
- Public key stored in `VaultState` as 64-byte uncompressed `X || Y`.
- The 65-byte signature is an instruction argument of the final `spend`/`close` transaction (not in the buffer).

### Key derivation: separate seeds by default

```
PQ keys   : SHA-256("PQVAULT_WOTS3_SK" / "PQVAULT_WOTS3_PUBSEED" || pqSeed || ...)    (app/src/pq-signer.ts)
secp256k1 : sk = SHA-256("PQVAULT_SECP256K1_V1" || classicalSeed || counter_u8)
            counter = 0, 1, ... until sk is a valid scalar in [1, n-1]       (app/src/classical.ts)
```

- **Default / recommended:** `StatefulPqKeypair.generate(depth)` draws two independent random 32-byte seeds (`pqSeed`, `classicalSeed`). Back them up separately (`backup()` / `fromSeeds()` / `fromBackup()`). Stealing one does not give the other.
- **Legacy single-seed mode:** `generate(depth, { seedMode: "single" })` / `fromSeed(seed, depth)` derives both keys from one seed (domain-separated). One backup, but one theft compromises both halves.
- **Ed25519Owner vaults:** the classical key is the owner's Solana keypair, independent of the PQ seed by construction; the secp256k1 key is unused.

`current_index` is always read from chain on restore.

### One-time-key guard (client)

`app/src/index-guard.ts` + `StatefulVaultClient`:

1. Right before signing, the client reads `VaultState.current_index` and **refuses to sign any other index** (`OneTimeKeyGuardError`).
2. Optional journal (`FileUsedIndexStore` / `MemoryUsedIndexStore`): `(vault, index, sha256(message))` is written (fsync) before the signature leaves the signer; a **different** message at a journaled index is refused, an identical one is allowed (WOTS+ is deterministic, so a retry leaks nothing).
3. Sends confirm against the blockhash's `lastValidBlockHeight`; only a definitively expired tx is re-sent (same bytes).

Neither guard can see another device. Use exactly one signer per vault (see below).

### Accounts and instructions

| Account | Seeds |
| --- | --- |
| `VaultState` | `["vault_state", owner]` — owner, PQ root, public seed, `current_index`, `max_signatures`, `depth`, `classical_pubkey[64]`, `classical_kind`, bumps (layout v4) |
| `Vault` | `["vault", vault_state]` — system-owned PDA holding the SOL |
| `SigBuffer` | `["sig_buffer", vault_state, payer]` — 2594-byte scratch account for the PQ signature |

`initialize(root, public_seed, depth, max_sigs, classical_kind, classical_pubkey)` (accounts: `payer`, `owner` both signers), `deposit(amount)`, `open_sig_buffer(total_len, first_chunk)`, `write_sig_buffer(offset, chunk)`, `spend(amount, index, signature, classical_sig: Option<[u8;65]>)`, `spend_from_buffer(amount, index, classical_sig)`, `close(index, signature, classical_sig)`, `close_from_buffer(index, classical_sig)`, `close_sig_buffer()`. Spend/close take an optional `owner` signer account (required for Ed25519Owner vaults). Buffer ops are per payer and untrusted, so they need no owner.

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

## Compute units (measured on Devnet, full run `test-results-devnet-v6.json`)

| Step | Secp256k1 | Ed25519Owner |
| --- | --- | --- |
| `initialize` (depth 4) | 14,100 | 9,602 |
| `spend_from_buffer` depth 4 | ~129,000 | ~93,900 |
| `close_from_buffer` depth 4 | ~123,200 | ~93,000 |
| `spend_from_buffer` / `close_from_buffer` depth 10 | ~132,700 / ~122,000 | n/a (not run) |
| `open_sig_buffer` / `write_sig_buffer` | ~8,600 / 3,877 | same |

CU varies by a few thousand per run because the WOTS+ chain lengths depend on the message digest. The secp256k1 half (`secp256k1_recover` + SHA-256) costs roughly 25-35k CU; Ed25519Owner costs nothing extra because the runtime already verified the owner's signature. All steps fit in the default 200k per-instruction budget.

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
bash scripts/devnet-e2e.sh          # build, deploy, run the full on-chain flow; every command uses -u devnet and checks the genesis hash
```

Cargo features (exactly one of each group): verifier `wots-v3` (default) | `wots-v2`; cluster `cluster-devnet` (default) | `cluster-mainnet` | `cluster-testnet` | `cluster-localnet`. The IDL exports `CLUSTER_TAG` and the TS client refuses to sign if it differs from the cluster it is talking to.

The program keypair (`target/deploy/*-keypair.json`) and wallet keypairs are **never** committed (see `.gitignore`). Generate your own program ID with `anchor keys sync` if you fork this.

## Tests

- **Spec/simulator tests** (10): determinism, secp256k1 half, full lifecycle, hybrid negatives, replay / skip-ahead / front-running / cross-domain, depth rules, reserved last leaf + rent edge cases, separate vs single seeds, Ed25519Owner mode, one-time-key guard + journal.
- **On-chain tests** (localnet and Devnet, 3 suites, 31 rejected-as-expected cases), including:
  - Secp256k1: valid PQ + bad classical -> `InvalidClassicalSignature`; valid classical + bad PQ -> `InvalidSignature`; classical sig over another message; replay, skip-ahead, destination substitution, cross-cluster, cross-program, wrong auth-path length / depth, rent edge cases, Ed25519-only close.
  - Ed25519Owner: valid PQ but owner omitted / present but not signing / an attacker signing as owner -> `OwnerSignatureRequired` / `AccountNotSigner`; owner signing but bad or forged PQ -> `InvalidSignature`; an unexpected secp256k1 sig -> `UnexpectedClassicalSignature`; non-zero classical key at init -> `InvalidClassicalKey`; replay; close without owner / with bad PQ.
  - Client guard: refuses a used index and a second message on a journaled leaf (no tx sent).

## Security model & limitations

Read this before drawing conclusions from the demo. This is a working prototype of the hybrid idea on Solana, **not** a quantum-safe wallet.

- **Program upgrade authority.** An upgradeable program can be replaced by whoever holds the upgrade authority (an ordinary Ed25519 key), which could drain every vault regardless of PQ signatures. **The Devnet deployment is immutable (upgrade authority removed)**, so nobody, including the author, can change or replace it: [tx](https://explorer.solana.com/tx/56WQ2MeeRfiCKv65fh8mPRGJ83Lg7uUGAKdESjRZRAq2s24X6LGKTG3tFAyfJdq5rztYue9oKbu7ZV93KsDBciYe?cluster=devnet). A fork you deploy yourself is upgradeable until you run `solana program set-upgrade-authority <PROGRAM_ID> --final`.
- **Solana itself still relies on Ed25519.** Consensus, fees, the fee payer, and every other account use Ed25519. If Ed25519 falls, the chain has bigger problems; the vault only protects the SOL held **in it** against someone deriving or forging the classical key.
- **One-time signatures are dangerous if reused.** Each WOTS+ leaf may sign exactly one message. Signing two different messages with the same leaf (restoring an old backup and signing again, two devices signing in parallel, re-signing after a dropped tx with a different amount) leaks key material and allows forgeries for that leaf. The chain never accepts a leaf twice and the client guard refuses non-current indices and conflicting messages it has journaled, but a second device with its own journal is invisible to both. Use one signer per vault; after a restore, wait until any in-flight transaction has expired and read `current_index` from chain before signing.
- **Capacity.** A depth-14 tree has 16,384 leaves; the last is reserved for `close`, so at most **16,383 spends**. Then the vault must be closed and a new one created.
- **Cost and UX.** PQ signatures are 2,146 + 32·depth bytes (**~2.2-2.6 KB**), larger than a 1,232-byte transaction, so every spend or close takes **4 transactions** (open buffer + 2 writes + spend/close).
- **SOL only.** No SPL tokens yet.
- **Unaudited custom crypto.** WOTS+/Merkle, the tweakable-hash addressing and the on-chain verifier were written from scratch and have not been independently reviewed. **Devnet only**; do not put real funds in it or in a fork of it. The cluster tag is compiled in, so a Devnet signature cannot be replayed on mainnet, but that is not an audit.
- **Hybrid ≠ theft protection.** The hybrid protects against a *mathematical* break of one scheme. Whoever steals the PQ seed **and** the classical key (or a single seed in legacy single-seed mode) controls the vault. Keep seeds offline and separate.
- **No proof-of-possession at `initialize`** for the secp256k1 key: registering a wrong key locks the vault. Always derive it with the client.
- **Classical schemes are classical.** Neither Ed25519 nor secp256k1 resists a quantum attacker; their job is to cover a bug in the new PQ code. secp256k1 mode exists to mirror the Bitcoin demo; on Solana Ed25519Owner is cheaper and simpler.
- The signature buffer is addressed by `(vault_state, payer)` and is untrusted bytes; a malicious payer can only waste their own rent.

## Android client (Solana Seeker)

`mobile/` is an Expo / React Native app for the Solana Seeker. It creates an Ed25519Owner vault, deposits SOL, spends with a hybrid WOTS+ signature plus the owner's Ed25519 signature, shows remaining spends, and closes the vault. The on-chain program is the immutable Devnet deployment `GaKVZ4SNZTMFq9VZoucn925aHCe6mVrT4PQjHK1AoP1b`. The app does not support secp256k1: the Seeker's Seed Vault holds Ed25519 keys.

The app hardcodes the Devnet RPC and refuses to sign or send unless the genesis hash is `EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG`. Owner signatures go through Solana Mobile Wallet Adapter, so the wallet key stays in the Seed Vault. The WOTS+ seed is generated on the phone and stored with `expo-secure-store`, which encrypts it with a key kept in the Android Keystore. No seed is compiled into the app.

### Install the debug APK on a Seeker

1. Build `mobile/android/app/build/outputs/apk/debug/app-debug.apk` (see `mobile/README.md`) or use the debug APK attached to the pull request.
2. On the Seeker, enable install from your computer: Settings → System → Developer options → USB debugging. A Seeker is a normal Android phone for sideloading.
3. Connect the phone and run `adb install -r app-debug.apk`. If Play Protect blocks the debug signature, allow the install for this app.
4. Open **Hybrid PQ Vault**. Connect the Seed Vault wallet when asked. Approve only on Devnet. The wallet will prompt once per transaction; a spend or close is several approvals because the WOTS+ signature is uploaded through the on-chain buffer.

The debug APK is signed with the Android debug keystore. It is for development on Devnet, not a Play Store build.

### Back up the seed

The WOTS+ seed is 32 random bytes, separate from the Seed Vault key. After creating a vault, open **Seed backup**, write the hex seed on paper, and keep that paper offline. The copy in the Android Keystore is encrypted, and it disappears with the phone. Do not screenshot the seed into a cloud photo backup, and do not put the paper next to a copy of another device's leaf journal.

To move a vault to a new phone you need that seed **and** a leaf index that is not behind the chain. The app can sync a restored phone forward only after you explicitly accept that this phone never signed the current leaf and that no other device has a signature still in flight. It will not do that by itself.

### Risks of the stateful one-time keys

Each WOTS+ leaf may sign exactly one message. The program stores `current_index` and will not accept a leaf twice, but a signature that was created and never landed (a crash, a dropped transaction, a second phone) still reveals hash-chain material if a different message is signed with the same leaf.

The app writes the next leaf index, and the hash of the exact message, to the Keystore **before** it produces a WOTS+ signature. A retry of that same message is safe, because WOTS+ is deterministic. A different amount, destination, or action at that leaf is refused. Before every signature the app reads `current_index` from Devnet and refuses to sign if the local index is behind it, which is what an old backup looks like. The last leaf of the tree is only used for close.

Use one phone per vault. This is experimental, unaudited cryptography. Devnet only. Do not put mainnet funds in it.

## Prior art and references

- **Dean Little, [solana-winternitz-vault](https://github.com/deanmlittle/solana-winternitz-vault)** (announced January 2025 on [X](https://x.com/deanmlittle/status/1875252002160308634)): a Winternitz one-time-signature, quantum-resistant lamports vault on Solana, plus the [solana-winternitz](https://github.com/deanmlittle/solana-winternitz) library. It predates this project and covers the same core idea (hash-based OTS guarding SOL in a program). What this repository adds is the stateful Merkle tree of many leaves with an on-chain index, and the hybrid PQ + classical (secp256k1 or Ed25519 owner) authorization.
- **Rob Hamilton's Bitcoin demo** ([X post](https://x.com/Rob1Ham/status/2130788580956180856)): hybrid SHRINCS + P-521 + secp256k1 signing on a Ledger; the inspiration for this Solana version.
- **Hybrid recommendations:** Germany's BSI technical guideline [TR-02102](https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr02102/tr02102_node.html) recommends combining classical and post-quantum mechanisms during the transition (for key agreement; see this [summary of TR-02102-1 version 2026-01](https://pqcstatus.com/articles/bsi-tr-02102-post-quantum/)). This vault applies the same "secure if either component holds" reasoning to signatures.

## Repository layout

```
programs/stateful-vault/src/   Anchor program: lib.rs, classical.rs, verifier.rs, wots_v3.rs, wots_v2.rs, message.rs, pq_hash.rs
app/src/                       TS client, signer (pq-signer.ts, classical.ts), one-time-key guard (index-guard.ts), simulator, demos
app/tests/                     spec tests (simulator) and on-chain tests (localnet / Devnet)
mobile/                        Android (Expo) Seeker client: WOTS+ signer, MWA, Keystore seed, Devnet-only UI
scripts/                       local-test.sh, devnet-e2e.sh
BUILD_NOTES.md                 build notes and layout history
test-results-*.json            recorded Devnet / localnet runs (public keys and tx signatures only)
```

