import { createHash, randomBytes } from "node:crypto";
import { PublicKey } from "@solana/web3.js";
import { classicalPublicKey, deriveSecp256k1Secret, signClassical } from "./classical.js";

/**
 * ============================================================================
 * WOTS+ v3 / XMSS-style stateful PQ signer (128-bit post-quantum)
 * WOTS+ v3 / XMSS tarzi durumlu kuantum-sonrasi imzalayici (128-bit PQ)
 * ============================================================================
 * Byte-for-byte compatible with programs/stateful-vault/src/wots_v3.rs:
 *   n = 32 (SHA-256), w = 16, len = 64 + 3 = 67 chains.
 *   Tweakable hash T(seed, ADRS, x) = SHA-256(publicSeed || ADRS || x)
 *   Signature = [3][depth][67*32][depth*32] = 2146 + 32*depth bytes
 *     depth 4: 2274 B, depth 8: 2402 B, depth 10: 2466 B
 *   => always submitted through the on-chain signature buffer (> 1232 B tx limit).
 * The public seed is derived from the PQ master seed, so the PQ seed plus
 * VaultState.current_index fully restores the PQ signer.
 *
 * Seeds (recommended default: SEPARATE):
 *   - generate(depth) draws two independent 32-byte seeds: `masterSeed` (PQ / WOTS+)
 *     and `classicalSeed` (secp256k1). Back up both; stealing one does not give the other.
 *   - fromSeeds(pqSeed, classicalSeed, depth) restores that setup.
 *   - fromSeed(seed, depth) / generate(depth, { seedMode: "single" }) is the legacy
 *     single-seed mode: both keys come from one seed (domain-separated), one backup,
 *     but one theft compromises both halves.
 *   - For Ed25519Owner vaults the classical half is the owner's Solana keypair, which
 *     is independent of the PQ seed by construction; the secp256k1 key is unused.
 */

export const SIG_VERSION_WOTS_V3 = 3;
export const MAX_MERKLE_DEPTH = 14;
export const WOTS_N = 32;
export const WOTS_W_MAX = 15;
export const WOTS_LEN1 = 64;
export const WOTS_LEN2 = 3;
export const WOTS_LEN = WOTS_LEN1 + WOTS_LEN2; // 67
export const WOTS_SIG_LEN = WOTS_LEN * WOTS_N; // 2144
export const HEADER_AND_WOTS_LEN = 2 + WOTS_SIG_LEN; // 2146
export const signatureLength = (depth: number) => HEADER_AND_WOTS_LEN + depth * WOTS_N;

const ADRS_WOTS_HASH = 0;
const ADRS_WOTS_PK = 1;
const ADRS_TREE = 2;
const ADRS_MSG = 3;
const DOMAIN_SK = Buffer.from("PQVAULT_WOTS3_SK", "utf8");
const DOMAIN_PUBSEED = Buffer.from("PQVAULT_WOTS3_PUBSEED", "utf8");

function sha256(...parts: Uint8Array[]): Buffer {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return h.digest();
}

function u64LeBytes(value: bigint | number): Buffer {
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64LE(BigInt(value), 0);
  return buf;
}

export function adrs(kind: number, leaf: number, chain = 0, step = 0, height = 0, treeIndex = 0): Buffer {
  const a = Buffer.alloc(32);
  a.writeUInt32BE(kind, 0);
  a.writeBigUInt64BE(BigInt(leaf), 8);
  a.writeUInt32BE(chain, 16);
  a.writeUInt32BE(step, 20);
  a.writeUInt32BE(height, 24);
  a.writeUInt32BE(treeIndex, 28);
  return a;
}

function chain(seed: Uint8Array, x: Uint8Array, leaf: number, chainIdx: number, start: number, steps: number): Buffer {
  let cur: Buffer = Buffer.from(x);
  const a = adrs(ADRS_WOTS_HASH, leaf, chainIdx);
  for (let s = start; s < start + steps; s++) {
    a.writeUInt32BE(s, 20);
    cur = sha256(seed, a, cur);
  }
  return cur;
}

export function computeWotsDigits(seed: Uint8Array, root: Uint8Array, leaf: number, message: Uint8Array): number[] {
  const digest = sha256(seed, adrs(ADRS_MSG, leaf), root, message);
  const d = new Array<number>(WOTS_LEN);
  let checksum = 0;
  for (let i = 0; i < WOTS_N; i++) {
    d[2 * i] = digest[i] >> 4;
    d[2 * i + 1] = digest[i] & 0x0f;
    checksum += WOTS_W_MAX - d[2 * i] + (WOTS_W_MAX - d[2 * i + 1]);
  }
  d[64] = (checksum >> 8) & 0x0f;
  d[65] = (checksum >> 4) & 0x0f;
  d[66] = checksum & 0x0f;
  return d;
}

/** Message domain: explicit program id + cluster tag (genesis hash). Mirrors message.rs. */
export interface MessageDomain {
  programId: PublicKey;
  clusterTag: Uint8Array; // 32 bytes
}
export const MSG_VERSION = Buffer.from("PQVAULT/v2", "utf8");
export const ACTION_SPEND = 1;
export const ACTION_CLOSE = 2;
export const KNOWN_GENESIS: Record<string, string> = {
  devnet: "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG",
  "mainnet-beta": "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d",
  testnet: "4uhcVJyU9pJkvQyS88uRDiswHXSCkY3zQawwpjk2NsNY",
};
export const LOCALNET_CLUSTER_TAG = createHash("sha256").update("PQVAULT/localnet").digest();

/** Cluster tag for a genesis hash: the hash itself for public clusters, fixed tag otherwise (localnet). */
export function clusterTagForGenesis(genesisHash: string): Buffer {
  return Object.values(KNOWN_GENESIS).includes(genesisHash)
    ? new PublicKey(genesisHash).toBuffer()
    : Buffer.from(LOCALNET_CLUSTER_TAG);
}

export function buildVaultMessage(
  domain: MessageDomain,
  action: number,
  vaultState: PublicKey,
  destination: PublicKey,
  amountLamports: bigint | number,
  index: bigint | number
): Buffer {
  if (domain.clusterTag.length !== 32) throw new Error("clusterTag must be 32 bytes");
  return Buffer.concat([
    MSG_VERSION,
    domain.programId.toBuffer(),
    Buffer.from(domain.clusterTag),
    Uint8Array.of(action),
    vaultState.toBuffer(),
    destination.toBuffer(),
    u64LeBytes(amountLamports),
    u64LeBytes(index),
  ]);
}

export function buildSpendMessage(domain: MessageDomain, vaultState: PublicKey, destination: PublicKey, amountLamports: bigint | number, index: bigint | number): Buffer {
  return buildVaultMessage(domain, ACTION_SPEND, vaultState, destination, amountLamports, index);
}

export function buildCloseMessage(domain: MessageDomain, vaultState: PublicKey, destination: PublicKey, index: bigint | number): Buffer {
  return buildVaultMessage(domain, ACTION_CLOSE, vaultState, destination, 0, index);
}


export interface PqPublicKey {
  root: Uint8Array;
  seed: Uint8Array;
  /** Tree depth committed on-chain; the signature's auth path must match it. */
  depth: number;
}

/** Local verifier mirroring wots_v3::verify. */
export function verifyPqSignature(
  pk: PqPublicKey,
  index: bigint | number,
  message: Uint8Array,
  signature: Uint8Array
): { valid: boolean; reason?: string } {
  const leaf = Number(index);
  if (signature.length < HEADER_AND_WOTS_LEN || signature[0] !== SIG_VERSION_WOTS_V3) {
    return { valid: false, reason: "InvalidSignatureFormat: bad version or too short" };
  }
  const depth = signature[1];
  if (depth !== pk.depth || depth === 0 || depth > MAX_MERKLE_DEPTH || signature.length !== signatureLength(depth)) {
    return { valid: false, reason: "InvalidSignatureFormat: bad depth or length" };
  }
  if (leaf < 0 || leaf >= 2 ** depth) {
    return { valid: false, reason: "InvalidSignatureIndex: out of tree bounds" };
  }
  const wots = signature.subarray(2, HEADER_AND_WOTS_LEN);
  const auth = signature.subarray(HEADER_AND_WOTS_LEN);
  const d = computeWotsDigits(pk.seed, pk.root, leaf, message);
  const pkParts: Buffer[] = [];
  for (let j = 0; j < WOTS_LEN; j++) {
    pkParts.push(chain(pk.seed, wots.subarray(j * WOTS_N, (j + 1) * WOTS_N), leaf, j, d[j], WOTS_W_MAX - d[j]));
  }
  let node = sha256(pk.seed, adrs(ADRS_WOTS_PK, leaf), ...pkParts);
  let cursor = leaf;
  for (let level = 0; level < depth; level++) {
    const sib = auth.subarray(level * WOTS_N, (level + 1) * WOTS_N);
    const a = adrs(ADRS_TREE, 0, 0, 0, level + 1, cursor >>> 1);
    node = (cursor & 1) === 0 ? sha256(pk.seed, a, node, sib) : sha256(pk.seed, a, sib, node);
    cursor >>>= 1;
  }
  if (!node.equals(Buffer.from(pk.root))) return { valid: false, reason: "InvalidSignature: Merkle root mismatch" };
  return { valid: true };
}

/** Stateful XMSS-style keypair: 2^depth WOTS+ v3 leaves under one Merkle root. */
export class StatefulPqKeypair {
  /** PQ (WOTS+) master seed. */
  public readonly masterSeed: Buffer;
  /** Seed of the secp256k1 key (== masterSeed in single-seed mode). */
  public readonly classicalSeed: Buffer;
  public readonly seedMode: "separate" | "single";
  public readonly publicSeed: Buffer;
  public readonly depth: number;
  public readonly maxSignatures: number;
  public readonly publicKeyRoot: Buffer;
  private localNextIndex = 0;
  private readonly levels: Buffer[][];

  private constructor(masterSeed: Buffer, depth: number, classicalSeed?: Buffer) {
    if (!Number.isInteger(depth) || depth < 1 || depth > MAX_MERKLE_DEPTH) {
      throw new Error(`WOTS+ tree depth must be an integer between 1 and ${MAX_MERKLE_DEPTH}`);
    }
    this.masterSeed = Buffer.from(masterSeed);
    this.classicalSeed = Buffer.from(classicalSeed ?? masterSeed);
    this.seedMode = classicalSeed ? "separate" : "single";
    this.publicSeed = sha256(DOMAIN_PUBSEED, this.masterSeed);
    this.depth = depth;
    this.maxSignatures = 1 << depth;

    const leaves: Buffer[] = [];
    for (let i = 0; i < this.maxSignatures; i++) leaves.push(this.leafHash(i));
    const levels: Buffer[][] = [leaves];
    let cur = leaves;
    let height = 0;
    while (cur.length > 1) {
      height++;
      const next: Buffer[] = [];
      for (let i = 0; i < cur.length; i += 2) {
        next.push(sha256(this.publicSeed, adrs(ADRS_TREE, 0, 0, 0, height, i >>> 1), cur[i], cur[i + 1]));
      }
      levels.push(next);
      cur = next;
    }
    this.levels = levels;
    this.publicKeyRoot = cur[0];
  }

  /**
   * New keypair. Default: two independent random seeds (PQ + secp256k1), the
   * recommended setup. `{ seedMode: "single" }` derives both from one seed (legacy).
   * Depth 14 (16,384 leaves) takes a while in pure JS (~1.1M SHA-256 per 1k leaves).
   */
  public static generate(depth = 4, opts: { seedMode?: "separate" | "single" } = {}): StatefulPqKeypair {
    return (opts.seedMode ?? "separate") === "separate"
      ? new StatefulPqKeypair(randomBytes(32), depth, randomBytes(32))
      : new StatefulPqKeypair(randomBytes(32), depth);
  }

  /** Legacy single-seed restore: PQ and secp256k1 keys both derived from `masterSeed`. */
  public static fromSeed(masterSeed: Uint8Array, depth = 4): StatefulPqKeypair {
    if (masterSeed.length !== 32) throw new Error("masterSeed must be exactly 32 bytes");
    return new StatefulPqKeypair(Buffer.from(masterSeed), depth);
  }

  /** Separate-seed restore (recommended): independent PQ seed and secp256k1 seed. */
  public static fromSeeds(pqSeed: Uint8Array, classicalSeed: Uint8Array, depth = 4): StatefulPqKeypair {
    if (pqSeed.length !== 32 || classicalSeed.length !== 32) throw new Error("seeds must be exactly 32 bytes");
    if (Buffer.from(pqSeed).equals(Buffer.from(classicalSeed))) throw new Error("separate seeds must differ (use fromSeed for single-seed mode)");
    return new StatefulPqKeypair(Buffer.from(pqSeed), depth, Buffer.from(classicalSeed));
  }

  /** Restore from `backup()` output. */
  public static fromBackup(b: { pqSeed: Uint8Array; classicalSeed?: Uint8Array; depth: number }): StatefulPqKeypair {
    return b.classicalSeed && !Buffer.from(b.classicalSeed).equals(Buffer.from(b.pqSeed))
      ? StatefulPqKeypair.fromSeeds(b.pqSeed, b.classicalSeed, b.depth)
      : StatefulPqKeypair.fromSeed(b.pqSeed, b.depth);
  }

  /** Secret material to back up offline (store the two seeds in different places when separate). */
  public backup(): { pqSeed: Buffer; classicalSeed?: Buffer; depth: number; seedMode: "separate" | "single" } {
    return this.seedMode === "separate"
      ? { pqSeed: Buffer.from(this.masterSeed), classicalSeed: Buffer.from(this.classicalSeed), depth: this.depth, seedMode: this.seedMode }
      : { pqSeed: Buffer.from(this.masterSeed), depth: this.depth, seedMode: this.seedMode };
  }

  /** secp256k1 secret derived from the classical seed (domain-separated), see classical.ts. */
  public get classicalSecret(): Buffer {
    return deriveSecp256k1Secret(this.classicalSeed);
  }
  /** 64-byte uncompressed secp256k1 public key stored in VaultState.classical_pubkey. */
  public get classicalPublicKey(): Buffer {
    return classicalPublicKey(this.classicalSecret);
  }
  public classicalPublicKeyAsNumberArray(): number[] {
    return Array.from(this.classicalPublicKey);
  }
  /** Classical half of the hybrid signature over the same canonical message (65 bytes). */
  public signClassical(message: Uint8Array): Buffer {
    return signClassical(this.classicalSecret, message);
  }

  public get publicKey(): PqPublicKey {
    return { root: this.publicKeyRoot, seed: this.publicSeed, depth: this.depth };
  }
  public get nextIndex(): number {
    return this.localNextIndex;
  }
  public get signatureLength(): number {
    return signatureLength(this.depth);
  }
  public syncIndexFromChain(onChainCurrentIndex: number | bigint): void {
    this.localNextIndex = Number(onChainCurrentIndex);
  }
  public rootAsNumberArray(): number[] {
    return Array.from(this.publicKeyRoot);
  }
  public seedAsNumberArray(): number[] {
    return Array.from(this.publicSeed);
  }

  private chainSecret(leaf: number, chainIdx: number): Buffer {
    const c = Buffer.alloc(4);
    c.writeUInt32BE(chainIdx, 0);
    return sha256(DOMAIN_SK, this.masterSeed, this.publicSeed, u64LeBytes(leaf), c);
  }

  private leafHash(leaf: number): Buffer {
    const parts: Buffer[] = [];
    for (let j = 0; j < WOTS_LEN; j++) parts.push(chain(this.publicSeed, this.chainSecret(leaf, j), leaf, j, 0, WOTS_W_MAX));
    return sha256(this.publicSeed, adrs(ADRS_WOTS_PK, leaf), ...parts);
  }

  public signAtIndex(index: number, message: Uint8Array): Buffer {
    if (!Number.isInteger(index) || index < 0 || index >= this.maxSignatures) {
      throw new Error(`Signature index ${index} out of range [0, ${this.maxSignatures - 1}]`);
    }
    const d = computeWotsDigits(this.publicSeed, this.publicKeyRoot, index, message);
    const parts: Buffer[] = [];
    for (let j = 0; j < WOTS_LEN; j++) parts.push(chain(this.publicSeed, this.chainSecret(index, j), index, j, 0, d[j]));
    const auth: Buffer[] = [];
    let cursor = index;
    for (let level = 0; level < this.depth; level++) {
      auth.push(this.levels[level][cursor ^ 1]);
      cursor >>>= 1;
    }
    return Buffer.concat([Buffer.from([SIG_VERSION_WOTS_V3, this.depth]), ...parts, ...auth]);
  }

  public signNext(message: Uint8Array): { index: number; signature: Buffer } {
    const index = this.localNextIndex;
    const signature = this.signAtIndex(index, message);
    this.localNextIndex += 1;
    return { index, signature };
  }
}
