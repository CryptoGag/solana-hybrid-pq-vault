import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes, u64le, utf8, writeU32be, writeU64be } from "./bytes";

/**
 * WOTS+ v3 signer. Byte-for-byte the same construction as
 * `app/src/pq-signer.ts` and `programs/stateful-vault/src/wots_v3.rs`.
 *
 * n = 32, w = 16, 67 chains. Tweakable hash SHA-256(publicSeed || ADRS || x).
 * Signature = [3][depth][67*32 chain values][depth*32 Merkle path].
 * The phone builds one-time keys from a seed; it does not keep a mutable index.
 * The journal in `indexGuard.ts` is the only place the next leaf is stored.
 */

export const SIG_VERSION_WOTS_V3 = 3;
export const MAX_MERKLE_DEPTH = 14;
export const WOTS_N = 32;
export const WOTS_W_MAX = 15;
export const WOTS_LEN1 = 64;
export const WOTS_LEN2 = 3;
export const WOTS_LEN = WOTS_LEN1 + WOTS_LEN2;
export const WOTS_SIG_LEN = WOTS_LEN * WOTS_N;
export const HEADER_AND_WOTS_LEN = 2 + WOTS_SIG_LEN;

const ADRS_WOTS_HASH = 0;
const ADRS_WOTS_PK = 1;
const ADRS_TREE = 2;
const ADRS_MSG = 3;
const DOMAIN_SK = utf8("PQVAULT_WOTS3_SK");
const DOMAIN_PUBSEED = utf8("PQVAULT_WOTS3_PUBSEED");

export function signatureLength(depth: number): number {
  return HEADER_AND_WOTS_LEN + depth * WOTS_N;
}

function hash(...parts: Uint8Array[]): Uint8Array {
  return sha256(concatBytes(...parts));
}

export function adrs(kind: number, leaf: number, chain = 0, step = 0, height = 0, treeIndex = 0): Uint8Array {
  const a = new Uint8Array(32);
  writeU32be(a, 0, kind);
  writeU64be(a, 8, leaf);
  writeU32be(a, 16, chain);
  writeU32be(a, 20, step);
  writeU32be(a, 24, height);
  writeU32be(a, 28, treeIndex);
  return a;
}

function chain(seed: Uint8Array, x: Uint8Array, leaf: number, chainIdx: number, start: number, steps: number): Uint8Array {
  let cur = x;
  const a = adrs(ADRS_WOTS_HASH, leaf, chainIdx);
  for (let s = start; s < start + steps; s++) {
    writeU32be(a, 20, s);
    cur = hash(seed, a, cur);
  }
  return cur;
}

export function computeWotsDigits(seed: Uint8Array, root: Uint8Array, leaf: number, message: Uint8Array): number[] {
  const digest = hash(seed, adrs(ADRS_MSG, leaf), root, message);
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

export interface PqPublicKey {
  root: Uint8Array;
  seed: Uint8Array;
  depth: number;
}

/** Local verifier mirroring wots_v3::verify. */
export function verifyPqSignature(
  pk: PqPublicKey,
  index: number,
  message: Uint8Array,
  signature: Uint8Array,
): { valid: boolean; reason?: string } {
  if (signature.length < HEADER_AND_WOTS_LEN || signature[0] !== SIG_VERSION_WOTS_V3) {
    return { valid: false, reason: "InvalidSignatureFormat: bad version or too short" };
  }
  const depth = signature[1];
  if (depth !== pk.depth || depth === 0 || depth > MAX_MERKLE_DEPTH || signature.length !== signatureLength(depth)) {
    return { valid: false, reason: "InvalidSignatureFormat: bad depth or length" };
  }
  if (index < 0 || index >= 2 ** depth) {
    return { valid: false, reason: "InvalidSignatureIndex: out of tree bounds" };
  }
  const wots = signature.subarray(2, HEADER_AND_WOTS_LEN);
  const auth = signature.subarray(HEADER_AND_WOTS_LEN);
  const d = computeWotsDigits(pk.seed, pk.root, index, message);
  const pkParts: Uint8Array[] = [];
  for (let j = 0; j < WOTS_LEN; j++) {
    pkParts.push(chain(pk.seed, wots.subarray(j * WOTS_N, (j + 1) * WOTS_N), index, j, d[j], WOTS_W_MAX - d[j]));
  }
  let node = hash(pk.seed, adrs(ADRS_WOTS_PK, index), ...pkParts);
  let cursor = index;
  for (let level = 0; level < depth; level++) {
    const sib = auth.subarray(level * WOTS_N, (level + 1) * WOTS_N);
    const a = adrs(ADRS_TREE, 0, 0, 0, level + 1, cursor >>> 1);
    node = (cursor & 1) === 0 ? hash(pk.seed, a, node, sib) : hash(pk.seed, a, sib, node);
    cursor >>>= 1;
  }
  for (let i = 0; i < 32; i++) {
    if (node[i] !== pk.root[i]) return { valid: false, reason: "InvalidSignature: Merkle root mismatch" };
  }
  return { valid: true };
}

/**
 * Stateless WOTS+ keypair. The next leaf index is NOT stored here.
 * `indexGuard.ts` persists it before `signAtIndex` is called.
 */
export class WotsKeypair {
  readonly masterSeed: Uint8Array;
  readonly publicSeed: Uint8Array;
  readonly depth: number;
  readonly maxSignatures: number;
  readonly publicKeyRoot: Uint8Array;
  private readonly levels: Uint8Array[][];

  private constructor(masterSeed: Uint8Array, depth: number) {
    if (!Number.isInteger(depth) || depth < 1 || depth > MAX_MERKLE_DEPTH) {
      throw new Error(`WOTS+ tree depth must be an integer between 1 and ${MAX_MERKLE_DEPTH}`);
    }
    if (masterSeed.length !== 32) throw new Error("masterSeed must be exactly 32 bytes");
    this.masterSeed = masterSeed;
    this.publicSeed = hash(DOMAIN_PUBSEED, masterSeed);
    this.depth = depth;
    this.maxSignatures = 1 << depth;

    const leaves: Uint8Array[] = [];
    for (let i = 0; i < this.maxSignatures; i++) leaves.push(this.leafHash(i));
    const levels: Uint8Array[][] = [leaves];
    let cur = leaves;
    let height = 0;
    while (cur.length > 1) {
      height++;
      const next: Uint8Array[] = [];
      for (let i = 0; i < cur.length; i += 2) {
        next.push(hash(this.publicSeed, adrs(ADRS_TREE, 0, 0, 0, height, i >>> 1), cur[i], cur[i + 1]));
      }
      levels.push(next);
      cur = next;
    }
    this.levels = levels;
    this.publicKeyRoot = cur[0];
  }

  static fromSeed(masterSeed: Uint8Array, depth: number): WotsKeypair {
    return new WotsKeypair(masterSeed, depth);
  }

  get signatureLength(): number {
    return signatureLength(this.depth);
  }

  private chainSecret(leaf: number, chainIdx: number): Uint8Array {
    const c = new Uint8Array(4);
    writeU32be(c, 0, chainIdx);
    return hash(DOMAIN_SK, this.masterSeed, this.publicSeed, u64le(leaf), c);
  }

  private leafHash(leaf: number): Uint8Array {
    const parts: Uint8Array[] = [];
    for (let j = 0; j < WOTS_LEN; j++) {
      parts.push(chain(this.publicSeed, this.chainSecret(leaf, j), leaf, j, 0, WOTS_W_MAX));
    }
    return hash(this.publicSeed, adrs(ADRS_WOTS_PK, leaf), ...parts);
  }

  /** Merkle authentication path (sibling at each level, leaf toward root). */
  merklePath(index: number): Uint8Array[] {
    if (!Number.isInteger(index) || index < 0 || index >= this.maxSignatures) {
      throw new Error(`Signature index ${index} out of range [0, ${this.maxSignatures - 1}]`);
    }
    const auth: Uint8Array[] = [];
    let cursor = index;
    for (let level = 0; level < this.depth; level++) {
      auth.push(this.levels[level][cursor ^ 1]);
      cursor >>>= 1;
    }
    return auth;
  }

  signAtIndex(index: number, message: Uint8Array): Uint8Array {
    if (!Number.isInteger(index) || index < 0 || index >= this.maxSignatures) {
      throw new Error(`Signature index ${index} out of range [0, ${this.maxSignatures - 1}]`);
    }
    const d = computeWotsDigits(this.publicSeed, this.publicKeyRoot, index, message);
    const parts: Uint8Array[] = [];
    for (let j = 0; j < WOTS_LEN; j++) {
      parts.push(chain(this.publicSeed, this.chainSecret(index, j), index, j, 0, d[j]));
    }
    const auth = this.merklePath(index);
    return concatBytes(Uint8Array.of(SIG_VERSION_WOTS_V3, this.depth), ...parts, ...auth);
  }
}
