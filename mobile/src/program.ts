import { sha256 } from "@noble/hashes/sha2.js";
import {
  ComputeBudgetProgram,
  PublicKey,
  SystemProgram,
  Transaction,
  TransactionInstruction,
  type AccountMeta,
} from "@solana/web3.js";
import { concatBytes, equalBytes, readU64le, u64le, utf8 } from "./bytes";
import { PROGRAM_ID } from "./cluster";

/** Largest legacy transaction Solana will accept. */
export const MAX_TX_BYTES = 1232;
/** Measured Ed25519Owner spend/close at depth 4 is ~94k CU. Leave headroom. */
export const SPEND_CU_LIMIT = 400_000;

export const VAULT_STATE_SEED = utf8("vault_state");
export const VAULT_SEED = utf8("vault");
export const SIG_BUFFER_SEED = utf8("sig_buffer");

const CLASSICAL_KIND_ED25519_OWNER = 1;

export function anchorDiscriminator(ixName: string): Uint8Array {
  return sha256(utf8(`global:${ixName}`)).subarray(0, 8);
}

export function accountDiscriminator(accountName: string): Uint8Array {
  return sha256(utf8(`account:${accountName}`)).subarray(0, 8);
}

export interface DerivedVault {
  vaultState: PublicKey;
  vaultStateBump: number;
  vault: PublicKey;
  vaultBump: number;
}

export function deriveVault(owner: PublicKey, programId: PublicKey = PROGRAM_ID): DerivedVault {
  const [vaultState, vaultStateBump] = PublicKey.findProgramAddressSync([VAULT_STATE_SEED, owner.toBytes()], programId);
  const [vault, vaultBump] = PublicKey.findProgramAddressSync([VAULT_SEED, vaultState.toBytes()], programId);
  return { vaultState, vaultStateBump, vault, vaultBump };
}

export function deriveSigBuffer(vaultState: PublicKey, payer: PublicKey, programId: PublicKey = PROGRAM_ID): PublicKey {
  return PublicKey.findProgramAddressSync([SIG_BUFFER_SEED, vaultState.toBytes(), payer.toBytes()], programId)[0];
}

export type ClassicalKindName = "secp256k1" | "ed25519Owner";

export interface DecodedVaultState {
  owner: PublicKey;
  publicKeyRoot: Uint8Array;
  publicSeed: Uint8Array;
  currentIndex: bigint;
  maxSignatures: bigint;
  depth: number;
  classicalPubkey: Uint8Array;
  classicalKind: ClassicalKindName;
  bump: number;
  vaultBump: number;
}

/** VaultState v4, after the 8-byte account discriminator. Declaration order from lib.rs. */
export function decodeVaultState(data: Uint8Array): DecodedVaultState {
  const disc = accountDiscriminator("VaultState");
  if (data.length < 8 + 32 + 32 + 32 + 8 + 8 + 1 + 64 + 1 + 1 + 1 || !equalBytes(data.subarray(0, 8), disc)) {
    throw new Error("account is not a VaultState v4 account for this program");
  }
  let o = 8;
  const owner = new PublicKey(data.subarray(o, (o += 32)));
  const publicKeyRoot = data.slice(o, (o += 32));
  const publicSeed = data.slice(o, (o += 32));
  const currentIndex = readU64le(data, o);
  o += 8;
  const maxSignatures = readU64le(data, o);
  o += 8;
  const depth = data[o++];
  const classicalPubkey = data.slice(o, (o += 64));
  const kindByte = data[o++];
  const bump = data[o++];
  const vaultBump = data[o++];
  if (kindByte !== 0 && kindByte !== 1) throw new Error(`unknown ClassicalKind byte ${kindByte}`);
  return {
    owner,
    publicKeyRoot,
    publicSeed,
    currentIndex,
    maxSignatures,
    depth,
    classicalPubkey,
    classicalKind: kindByte === CLASSICAL_KIND_ED25519_OWNER ? "ed25519Owner" : "secp256k1",
    bump,
    vaultBump,
  };
}

function ix(discName: string, data: Uint8Array, keys: AccountMeta[]): TransactionInstruction {
  return new TransactionInstruction({
    programId: PROGRAM_ID,
    keys,
    data: Buffer.from(concatBytes(anchorDiscriminator(discName), data)),
  });
}

function u16le(n: number): Uint8Array {
  return Uint8Array.of(n & 0xff, (n >> 8) & 0xff);
}

function vecBytes(chunk: Uint8Array): Uint8Array {
  const len = u64le(BigInt(chunk.length)).subarray(0, 4);
  return concatBytes(len, chunk);
}

/** Remaining spends. The last leaf is reserved for close, so it is not counted. */
export function remainingSpends(currentIndex: bigint, maxSignatures: bigint): bigint {
  const last = maxSignatures - 1n;
  if (currentIndex >= last) return 0n;
  return last - currentIndex;
}

export function initializeIx(params: {
  payer: PublicKey;
  owner: PublicKey;
  vaultState: PublicKey;
  vault: PublicKey;
  root: Uint8Array;
  publicSeed: Uint8Array;
  depth: number;
  maxSignatures: bigint;
}): TransactionInstruction {
  if (params.root.length !== 32 || params.publicSeed.length !== 32) throw new Error("root and public seed must be 32 bytes");
  const data = concatBytes(
    params.root,
    params.publicSeed,
    Uint8Array.of(params.depth),
    u64le(params.maxSignatures),
    Uint8Array.of(CLASSICAL_KIND_ED25519_OWNER),
    new Uint8Array(64),
  );
  return ix("initialize", data, [
    { pubkey: params.payer, isSigner: true, isWritable: true },
    { pubkey: params.owner, isSigner: true, isWritable: false },
    { pubkey: params.vaultState, isSigner: false, isWritable: true },
    { pubkey: params.vault, isSigner: false, isWritable: true },
    { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
  ]);
}

export function depositIx(params: {
  depositor: PublicKey;
  vaultState: PublicKey;
  vault: PublicKey;
  amount: bigint;
}): TransactionInstruction {
  return ix("deposit", u64le(params.amount), [
    { pubkey: params.depositor, isSigner: true, isWritable: true },
    { pubkey: params.vaultState, isSigner: false, isWritable: false },
    { pubkey: params.vault, isSigner: false, isWritable: true },
    { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
  ]);
}

export function openSigBufferIx(params: {
  payer: PublicKey;
  vaultState: PublicKey;
  sigBuffer: PublicKey;
  totalLen: number;
  firstChunk: Uint8Array;
}): TransactionInstruction {
  return ix("open_sig_buffer", concatBytes(u16le(params.totalLen), vecBytes(params.firstChunk)), [
    { pubkey: params.payer, isSigner: true, isWritable: true },
    { pubkey: params.vaultState, isSigner: false, isWritable: false },
    { pubkey: params.sigBuffer, isSigner: false, isWritable: true },
    { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
  ]);
}

export function writeSigBufferIx(params: {
  payer: PublicKey;
  sigBuffer: PublicKey;
  offset: number;
  chunk: Uint8Array;
}): TransactionInstruction {
  return ix("write_sig_buffer", concatBytes(u16le(params.offset), vecBytes(params.chunk)), [
    { pubkey: params.payer, isSigner: true, isWritable: false },
    { pubkey: params.sigBuffer, isSigner: false, isWritable: true },
  ]);
}

export function closeSigBufferIx(payer: PublicKey, sigBuffer: PublicKey): TransactionInstruction {
  return ix("close_sig_buffer", new Uint8Array(0), [
    { pubkey: payer, isSigner: true, isWritable: true },
    { pubkey: sigBuffer, isSigner: false, isWritable: true },
  ]);
}

/**
 * Ed25519Owner: classical_sig is None (a single 0 byte) and the owner account is
 * included as a signer. Anchor's Option account treats the program id as None;
 * we pass the real owner so the program requires that signature.
 * When owner and payer are the same wallet key, the meta is repeated. Solana
 * deduplicates the key and the runtime still reports it as a signer.
 */
export function spendFromBufferIx(params: {
  payer: PublicKey;
  owner: PublicKey;
  vaultState: PublicKey;
  vault: PublicKey;
  destination: PublicKey;
  sigBuffer: PublicKey;
  amount: bigint;
  index: bigint;
}): TransactionInstruction {
  const data = concatBytes(u64le(params.amount), u64le(params.index), Uint8Array.of(0));
  return ix("spend_from_buffer", data, [
    { pubkey: params.payer, isSigner: true, isWritable: true },
    { pubkey: params.vaultState, isSigner: false, isWritable: true },
    { pubkey: params.vault, isSigner: false, isWritable: true },
    { pubkey: params.destination, isSigner: false, isWritable: true },
    { pubkey: params.sigBuffer, isSigner: false, isWritable: true },
    { pubkey: params.owner, isSigner: true, isWritable: false },
    { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
  ]);
}

export function closeFromBufferIx(params: {
  payer: PublicKey;
  owner: PublicKey;
  vaultState: PublicKey;
  vault: PublicKey;
  destination: PublicKey;
  sigBuffer: PublicKey;
  index: bigint;
}): TransactionInstruction {
  const data = concatBytes(u64le(params.index), Uint8Array.of(0));
  return ix("close_from_buffer", data, [
    { pubkey: params.payer, isSigner: true, isWritable: true },
    { pubkey: params.vaultState, isSigner: false, isWritable: true },
    { pubkey: params.vault, isSigner: false, isWritable: true },
    { pubkey: params.destination, isSigner: false, isWritable: true },
    { pubkey: params.sigBuffer, isSigner: false, isWritable: true },
    { pubkey: params.owner, isSigner: true, isWritable: false },
    { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
  ]);
}

export function spendCuIx(): TransactionInstruction {
  return ComputeBudgetProgram.setComputeUnitLimit({ units: SPEND_CU_LIMIT });
}

/** Byte length of the legacy transaction as it will be sent, with `feePayer` signing. */
export function serializedSize(ixs: TransactionInstruction[], feePayer: PublicKey): number {
  const tx = new Transaction().add(...ixs);
  tx.feePayer = feePayer;
  tx.recentBlockhash = "11111111111111111111111111111111";
  const message = tx.compileMessage();
  const msgLen = message.serialize().length;
  const nSigs = message.header.numRequiredSignatures;
  return 1 + 64 * nSigs + msgLen;
}

function maxChunk(max: number, mk: (n: number) => TransactionInstruction, feePayer: PublicKey): number {
  let lo = 1;
  let hi = max;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    const size = serializedSize([mk(mid)], feePayer);
    if (size <= MAX_TX_BYTES) lo = mid;
    else hi = mid - 1;
  }
  if (serializedSize([mk(lo)], feePayer) > MAX_TX_BYTES) {
    throw new Error("signature chunk does not fit in a Solana transaction");
  }
  return lo;
}

export interface SignatureBufferPlan {
  /** Close a leftover buffer from an earlier attempt, if the caller asks for it. */
  closeStale?: TransactionInstruction;
  writes: TransactionInstruction[];
  finalIx: TransactionInstruction;
}

/**
 * Split a WOTS+ signature into open + write transactions that each fit in 1232 bytes,
 * plus the final spend_from_buffer or close_from_buffer instruction.
 */
export function planSignatureBuffer(params: {
  action: "spend" | "close";
  payer: PublicKey;
  owner: PublicKey;
  vaultState: PublicKey;
  vault: PublicKey;
  destination: PublicKey;
  signature: Uint8Array;
  amount: bigint;
  index: bigint;
  closeStaleBuffer: boolean;
}): { transactions: TransactionInstruction[][]; finalWithBudget: TransactionInstruction[] } {
  const sigBuffer = deriveSigBuffer(params.vaultState, params.payer);
  const openIx = (n: number) =>
    openSigBufferIx({
      payer: params.payer,
      vaultState: params.vaultState,
      sigBuffer,
      totalLen: params.signature.length,
      firstChunk: params.signature.subarray(0, n),
    });
  const firstLen = maxChunk(params.signature.length, openIx, params.payer);
  const txs: TransactionInstruction[][] = [];
  if (params.closeStaleBuffer) txs.push([closeSigBufferIx(params.payer, sigBuffer)]);
  txs.push([openIx(firstLen)]);
  let off = firstLen;
  if (off < params.signature.length) {
    const writeAt = (n: number) =>
      writeSigBufferIx({
        payer: params.payer,
        sigBuffer,
        offset: off,
        chunk: params.signature.subarray(off, off + n),
      });
    const writeLen = maxChunk(Math.min(params.signature.length - off, 1200), writeAt, params.payer);
    for (; off < params.signature.length; off += writeLen) {
      const n = Math.min(writeLen, params.signature.length - off);
      txs.push([
        writeSigBufferIx({
          payer: params.payer,
          sigBuffer,
          offset: off,
          chunk: params.signature.subarray(off, off + n),
        }),
      ]);
    }
  }
  const finalIx =
    params.action === "spend"
      ? spendFromBufferIx({
          payer: params.payer,
          owner: params.owner,
          vaultState: params.vaultState,
          vault: params.vault,
          destination: params.destination,
          sigBuffer,
          amount: params.amount,
          index: params.index,
        })
      : closeFromBufferIx({
          payer: params.payer,
          owner: params.owner,
          vaultState: params.vaultState,
          vault: params.vault,
          destination: params.destination,
          sigBuffer,
          index: params.index,
        });
  return { transactions: txs, finalWithBudget: [spendCuIx(), finalIx] };
}
