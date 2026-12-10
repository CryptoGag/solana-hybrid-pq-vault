import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";

/**
 * Client-side one-time-key (WOTS+ leaf) safety.
 *
 * A WOTS+ leaf may sign exactly ONE message. Signing two different messages with the
 * same leaf reveals enough hash-chain values for an attacker to forge signatures for
 * that leaf. The program never accepts a leaf twice (current_index only grows), but a
 * signature that was produced and leaked without landing on-chain (a dropped tx, a
 * second device signing in parallel, a wallet restored from an old backup that signs
 * again at an index it already used) is still dangerous. This module adds two guards:
 *
 *  1. Chain guard (always on in StatefulVaultClient): read VaultState.current_index
 *     right before signing and refuse to sign any other index.
 *  2. Optional local journal (UsedIndexStore): record (vault, index, sha256(message))
 *     BEFORE the signature leaves the signer and refuse to sign a DIFFERENT message at
 *     an index already in the journal. Re-signing the identical message is allowed
 *     (WOTS+ is deterministic: the signature is byte-identical, nothing new leaks),
 *     which makes retries of a dropped transaction safe.
 *
 * Neither guard can see a second device with its own journal. Use one signer per
 * vault, and after restoring a backup never sign until the journal (or the chain,
 * once any in-flight tx has expired) shows the true next index.
 */

export class OneTimeKeyGuardError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "OneTimeKeyGuardError";
  }
}

export interface UsedIndexStore {
  /** Hex sha256 of the message previously signed at (vault, index), if any. */
  get(vault: string, index: number): string | undefined;
  /** Record a signature at (vault, index) BEFORE it is broadcast (write-ahead). */
  record(vault: string, index: number, messageHashHex: string): void;
}

export class MemoryUsedIndexStore implements UsedIndexStore {
  private readonly m = new Map<string, string>();
  get(vault: string, index: number) {
    return this.m.get(`${vault}:${index}`);
  }
  record(vault: string, index: number, h: string) {
    this.m.set(`${vault}:${index}`, h);
  }
}

/** JSON journal on disk: { "<vault_state>": { "<index>": "<sha256(message) hex>" } }. Written with fsync. */
export class FileUsedIndexStore implements UsedIndexStore {
  private data: Record<string, Record<string, string>>;
  constructor(public readonly file: string) {
    this.data = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, "utf8")) : {};
  }
  get(vault: string, index: number) {
    return this.data[vault]?.[String(index)];
  }
  record(vault: string, index: number, h: string) {
    (this.data[vault] ??= {})[String(index)] = h;
    fs.mkdirSync(path.dirname(this.file), { recursive: true });
    const tmp = this.file + ".tmp";
    const fd = fs.openSync(tmp, "w", 0o600);
    fs.writeSync(fd, JSON.stringify(this.data, null, 2));
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fs.renameSync(tmp, this.file);
  }
}

export const messageHashHex = (m: Uint8Array) => createHash("sha256").update(m).digest("hex");

/**
 * Throws OneTimeKeyGuardError unless it is safe to sign `message` at `index`.
 * Call right before signing, with `onChainIndex` freshly read from VaultState.
 */
export function guardLeaf(p: {
  vault: string;
  index: number;
  onChainIndex: number;
  message: Uint8Array;
  store?: UsedIndexStore;
}): void {
  if (p.index !== p.onChainIndex) {
    throw new OneTimeKeyGuardError(
      `refusing to sign leaf ${p.index}: on-chain current_index is ${p.onChainIndex} (sync the signer with recoverNextIndex)`
    );
  }
  if (!p.store) return;
  const h = messageHashHex(p.message);
  const prev = p.store.get(p.vault, p.index);
  if (prev && prev !== h) {
    throw new OneTimeKeyGuardError(
      `refusing to sign leaf ${p.index}: it already signed a different message (journal). Signing again would leak the one-time key.`
    );
  }
  if (!prev) p.store.record(p.vault, p.index, h);
}
