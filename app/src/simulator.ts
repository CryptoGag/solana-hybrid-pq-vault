import { Keypair, LAMPORTS_PER_SOL, PublicKey } from "@solana/web3.js";
import { verifyClassical } from "./classical.js";
import {
  buildCloseMessage,
  buildSpendMessage,
  LOCALNET_CLUSTER_TAG,
  type MessageDomain,
  verifyPqSignature,
} from "./pq-signer.js";

export { Keypair, LAMPORTS_PER_SOL, PublicKey };

/**
 * ============================================================================
 * Pure TypeScript simulator of programs/stateful-vault (kept in line with lib.rs)
 * programs/stateful-vault'un saf TypeScript simulatoru (lib.rs ile birebir)
 * ============================================================================
 * Hybrid: every spend/close needs a valid PQ signature AND the vault's classical half,
 * checked classical-first like the program: either a secp256k1 signature over the same
 * canonical message (classicalKind "secp256k1", classical.ts) or the vault owner among the
 * transaction signers (classicalKind "ed25519Owner"; pass `signers`).
 * Mirrors: PDAs, initialize(root, public_seed, max_sigs >= 2), deposit (rent
 * check), spend(amount, index, signature) with the message rebuilt from the
 * domain (program id + cluster tag + action), last leaf reserved for close,
 * destination != vault / vault_state, rent edge cases, and the PQ-authorized
 * close(index, signature) that drains to a signed recipient. Error codes match
 * the program's VaultError names.
 */

export const DEFAULT_PROGRAM_ID = new PublicKey("GaKVZ4SNZTMFq9VZoucn925aHCe6mVrT4PQjHK1AoP1b");
/** Rent-exempt minimum for a 0-byte account (devnet value at time of writing). */
export const DEFAULT_RENT_EXEMPT_MIN_0 = 329_600n;

export const VAULT_STATE_SEED = Buffer.from("vault_state", "utf8");
export const VAULT_SEED = Buffer.from("vault", "utf8");

export interface SimulatedVaultState {
  owner: PublicKey;
  publicKeyRoot: Buffer;
  publicSeed: Buffer;
  depth: number;
  classicalPublicKey: Buffer;
  classicalKind: "secp256k1" | "ed25519Owner";
  currentIndex: bigint;
  maxSignatures: bigint;
  bump: number;
  vaultBump: number;
}

export interface DerivedVaultPdas {
  vaultStatePda: PublicKey;
  vaultStateBump: number;
  vaultPda: PublicKey;
  vaultBump: number;
}

export function deriveVaultPdas(owner: PublicKey, programId: PublicKey = DEFAULT_PROGRAM_ID): DerivedVaultPdas {
  const [vaultStatePda, vaultStateBump] = PublicKey.findProgramAddressSync([VAULT_STATE_SEED, owner.toBuffer()], programId);
  const [vaultPda, vaultBump] = PublicKey.findProgramAddressSync([VAULT_SEED, vaultStatePda.toBuffer()], programId);
  return { vaultStatePda, vaultStateBump, vaultPda, vaultBump };
}

export class VaultSimulationError extends Error {
  public readonly code: string;
  constructor(code: string, message: string) {
    super(`[${code}] ${message}`);
    this.name = "VaultSimulationError";
    this.code = code;
  }
}

export class StatefulVaultSimulator {
  public readonly programId: PublicKey;
  public readonly domain: MessageDomain;
  public readonly rentExemptMin: bigint;
  private readonly vaultStates = new Map<string, SimulatedVaultState>();
  private readonly balances = new Map<string, bigint>();

  constructor(opts: { programId?: PublicKey; clusterTag?: Uint8Array; rentExemptMin?: bigint } = {}) {
    this.programId = opts.programId ?? DEFAULT_PROGRAM_ID;
    this.domain = { programId: this.programId, clusterTag: opts.clusterTag ?? LOCALNET_CLUSTER_TAG };
    this.rentExemptMin = opts.rentExemptMin ?? DEFAULT_RENT_EXEMPT_MIN_0;
  }

  public airdrop(pubkey: PublicKey, lamports: bigint | number): void {
    const k = pubkey.toBase58();
    this.balances.set(k, (this.balances.get(k) ?? 0n) + BigInt(lamports));
  }

  public getBalance(pubkey: PublicKey): bigint {
    return this.balances.get(pubkey.toBase58()) ?? 0n;
  }

  public fetchVaultState(vaultStatePda: PublicKey): SimulatedVaultState {
    const s = this.vaultStates.get(vaultStatePda.toBase58());
    if (!s) throw new VaultSimulationError("AccountNotInitialized", `VaultState ${vaultStatePda.toBase58()} does not exist`);
    return { ...s, publicKeyRoot: Buffer.from(s.publicKeyRoot), publicSeed: Buffer.from(s.publicSeed) };
  }

  public initialize(p: { owner: PublicKey; root: Uint8Array; publicSeed: Uint8Array; depth: number; maxSigs: bigint | number; classicalPublicKey?: Uint8Array; classicalKind?: "secp256k1" | "ed25519Owner" }): DerivedVaultPdas {
    const max = BigInt(p.maxSigs);
    const kind = p.classicalKind ?? "secp256k1";
    const ck = p.classicalPublicKey ?? new Uint8Array(64);
    if (!Number.isInteger(p.depth) || p.depth < 1 || p.depth > 14) throw new VaultSimulationError("InvalidTreeDepth", "depth must be 1..=14");
    if (max < 2n) throw new VaultSimulationError("InvalidMaxSignatures", "max_signatures must be >= 2 (last leaf reserved for close)");
    if (ck.length !== 64) throw new VaultSimulationError("InvalidClassicalKey", "classical public key must be 64 bytes");
    if (kind === "secp256k1" && ck.every((b) => b === 0)) throw new VaultSimulationError("InvalidClassicalKey", "secp256k1 key must be non-zero");
    if (kind === "ed25519Owner" && !ck.every((b) => b === 0)) throw new VaultSimulationError("InvalidClassicalKey", "Ed25519Owner vaults store an all-zero classical key");
    if (max > 1n << BigInt(p.depth)) throw new VaultSimulationError("MaxSignaturesExceedsTree", "max_signatures must be <= 2^depth");
    if (p.root.length !== 32 || p.publicSeed.length !== 32) throw new VaultSimulationError("InvalidRoot", "root and public_seed must be 32 bytes");
    const pdas = deriveVaultPdas(p.owner, this.programId);
    const key = pdas.vaultStatePda.toBase58();
    if (this.vaultStates.has(key)) throw new VaultSimulationError("AccountAlreadyInUse", "VaultState already initialized");
    this.vaultStates.set(key, {
      owner: p.owner,
      publicKeyRoot: Buffer.from(p.root),
      publicSeed: Buffer.from(p.publicSeed),
      depth: p.depth,
      classicalPublicKey: Buffer.from(ck),
      classicalKind: kind,
      currentIndex: 0n,
      maxSignatures: max,
      bump: pdas.vaultStateBump,
      vaultBump: pdas.vaultBump,
    });
    return pdas;
  }

  public deposit(p: { depositor: PublicKey; vaultStatePda: PublicKey; amount: bigint | number }): bigint {
    const amount = BigInt(p.amount);
    if (amount <= 0n) throw new VaultSimulationError("InvalidAmount", "Transfer amount must be > 0");
    const state = this.fetchVaultState(p.vaultStatePda);
    const vault = deriveVaultPdas(state.owner, this.programId).vaultPda;
    const after = this.getBalance(vault) + amount;
    if (after < this.rentExemptMin) throw new VaultSimulationError("VaultBelowRentExempt", "Vault would end below the rent-exempt minimum");
    const dep = this.getBalance(p.depositor);
    if (dep < amount) throw new VaultSimulationError("InsufficientFunds", "Depositor has insufficient SOL");
    this.balances.set(p.depositor.toBase58(), dep - amount);
    this.balances.set(vault.toBase58(), after);
    return after;
  }

  private authorize(state: SimulatedVaultState, vaultStatePda: PublicKey, destination: PublicKey, index: bigint, message: Buffer, signature: Uint8Array, classicalSig: Uint8Array | null | undefined, signers: PublicKey[] = []) {
    const vault = deriveVaultPdas(state.owner, this.programId).vaultPda;
    if (destination.equals(vault) || destination.equals(vaultStatePda)) {
      throw new VaultSimulationError("InvalidDestination", "Destination must not be the vault or vault_state account");
    }
    if (state.currentIndex >= state.maxSignatures) throw new VaultSimulationError("SignaturesExhausted", "All PQ signatures exhausted");
    if (index !== state.currentIndex) throw new VaultSimulationError("InvalidSignatureIndex", `Expected index ${state.currentIndex}, got ${index}`);
    // Hybrid: classical half first (as in classical.rs), then PQ.
    if (state.classicalKind === "secp256k1") {
      if (!classicalSig || !verifyClassical(state.classicalPublicKey, message, classicalSig)) {
        throw new VaultSimulationError("InvalidClassicalSignature", "secp256k1 signature invalid for this message");
      }
    } else {
      if (classicalSig) throw new VaultSimulationError("UnexpectedClassicalSignature", "Ed25519Owner vault: no secp256k1 signature expected");
      if (!signers.some((k) => k.equals(state.owner))) throw new VaultSimulationError("OwnerSignatureRequired", "Ed25519Owner vault: the owner must sign");
    }
    const v = verifyPqSignature({ root: state.publicKeyRoot, seed: state.publicSeed, depth: state.depth }, index, message, signature);
    if (!v.valid) {
      throw new VaultSimulationError(v.reason?.startsWith("InvalidSignatureFormat") ? "InvalidSignatureFormat" : "InvalidSignature", v.reason ?? "verification failed");
    }
    return vault;
  }

  /** Mirrors `spend(amount, index, signature)` / `spend_from_buffer`. */
  public spend(p: { vaultStatePda: PublicKey; destination: PublicKey; amount: bigint | number; index: bigint | number; signature: Uint8Array; classicalSig?: Uint8Array | null; signers?: PublicKey[] }) {
    const amount = BigInt(p.amount);
    const index = BigInt(p.index);
    if (amount <= 0n) throw new VaultSimulationError("InvalidAmount", "Transfer amount must be > 0");
    const state = this.vaultStates.get(p.vaultStatePda.toBase58());
    if (!state) throw new VaultSimulationError("AccountNotInitialized", "VaultState not found");
    const vaultPda = deriveVaultPdas(state.owner, this.programId).vaultPda;
    if (p.destination.equals(vaultPda) || p.destination.equals(p.vaultStatePda)) {
      throw new VaultSimulationError("InvalidDestination", "Destination must not be the vault or vault_state account");
    }
    if (state.currentIndex >= state.maxSignatures) throw new VaultSimulationError("SignaturesExhausted", "All PQ signatures exhausted");
    if (index + 1n >= state.maxSignatures) throw new VaultSimulationError("LastIndexReservedForClose", "The last index is reserved for close");
    const message = buildSpendMessage(this.domain, p.vaultStatePda, p.destination, amount, index);
    const vault = this.authorize(state, p.vaultStatePda, p.destination, index, message, p.signature, p.classicalSig, p.signers);

    const bal = this.getBalance(vault);
    if (bal < amount) throw new VaultSimulationError("InsufficientVaultFunds", `Vault balance ${bal} < requested ${amount}`);
    const remaining = bal - amount;
    if (remaining !== 0n && remaining < this.rentExemptMin) throw new VaultSimulationError("VaultBelowRentExempt", "Vault would be left below the rent-exempt minimum");
    const destAfter = this.getBalance(p.destination) + amount;
    if (destAfter < this.rentExemptMin) throw new VaultSimulationError("DestinationBelowRentExempt", "Destination would not be rent-exempt");

    this.balances.set(vault.toBase58(), remaining);
    this.balances.set(p.destination.toBase58(), destAfter);
    state.currentIndex += 1n;
    return { usedIndex: index, nextIndex: state.currentIndex, remainingBalance: remaining };
  }

  /** Mirrors the PQ-authorized `close(index, signature)` / `close_from_buffer`. */
  public close(p: { vaultStatePda: PublicKey; destination: PublicKey; index: bigint | number; signature: Uint8Array; classicalSig?: Uint8Array | null; signers?: PublicKey[] }): bigint {
    const index = BigInt(p.index);
    const state = this.vaultStates.get(p.vaultStatePda.toBase58());
    if (!state) throw new VaultSimulationError("AccountNotInitialized", "VaultState not found");
    const message = buildCloseMessage(this.domain, p.vaultStatePda, p.destination, index);
    const vault = this.authorize(state, p.vaultStatePda, p.destination, index, message, p.signature, p.classicalSig, p.signers);
    const remaining = this.getBalance(vault);
    if (remaining > 0n && this.getBalance(p.destination) + remaining < this.rentExemptMin) {
      throw new VaultSimulationError("DestinationBelowRentExempt", "Destination would not be rent-exempt");
    }
    this.balances.set(vault.toBase58(), 0n);
    this.balances.set(p.destination.toBase58(), this.getBalance(p.destination) + remaining);
    this.vaultStates.delete(p.vaultStatePda.toBase58());
    return remaining;
  }
}
