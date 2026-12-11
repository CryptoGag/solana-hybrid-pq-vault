import { sha256 } from "@noble/hashes/sha2.js";
import { toHex } from "./bytes";

/**
 * One-time WOTS+ leaf guard.
 *
 * A leaf may sign exactly one message. The program rejects a reused index, but a
 * signature that was produced and never landed (crash, dropped transaction, restored
 * backup) still leaks the hash chains if a second message is signed with that leaf.
 *
 * Rules enforced here:
 *  1. The journal's next leaf index is saved and the write is awaited BEFORE the
 *     signature function is called.
 *  2. If the local next index is behind the vault's on-chain current_index, signing
 *     is refused. That is the restored-backup case: this device does not know whether
 *     the current leaf was already used off-chain.
 *  3. Re-signing the identical message is allowed (WOTS+ is deterministic). A different
 *     message at a reserved leaf is refused.
 *  4. The last leaf (maxSignatures - 1) can only be used for close.
 */

export type GuardCode = "behind" | "conflict" | "last-leaf" | "ahead" | "inconsistent" | "range";

export class OneTimeKeyGuardError extends Error {
  readonly code: GuardCode;
  constructor(code: GuardCode, message: string) {
    super(message);
    this.name = "OneTimeKeyGuardError";
    this.code = code;
  }
}

export type VaultAction = "spend" | "close";

export interface PendingIntent {
  index: number;
  action: VaultAction;
  destination: string;
  amountLamports: string;
  messageHash: string;
}

export interface LeafJournal {
  /** Next leaf that has not been reserved. Written before any signature. */
  nextIndex: number;
  /** sha256 hex of the message reserved for each leaf index. */
  leaves: Record<string, string>;
  /** Exact intent reserved for the in-flight leaf, so a retry cannot drift. */
  pending?: PendingIntent;
}

export interface DurableJournalStore {
  load(vault: string): Promise<LeafJournal | null>;
  /** Resolves only after the record is durable (fsync or Keystore-backed store). */
  save(vault: string, journal: LeafJournal): Promise<void>;
}

export function messageHashHex(message: Uint8Array): string {
  return toHex(sha256(message));
}

/** Journal key binds the vault PDA to the Merkle root, so a new tree starts at 0. */
export function journalId(vaultState: string, rootHex: string): string {
  return `${vaultState}:${rootHex}`;
}

export class MemoryJournalStore implements DurableJournalStore {
  private readonly m = new Map<string, LeafJournal>();
  async load(vault: string): Promise<LeafJournal | null> {
    const hit = this.m.get(vault);
    return hit ? structuredClone(hit) : null;
  }
  async save(vault: string, journal: LeafJournal): Promise<void> {
    this.m.set(vault, structuredClone(journal));
  }
}

/**
 * Move the local next index forward to the chain after the user explicitly accepts
 * that no other device has a signature in flight for the current leaf.
 * Never rolls the journal backwards and never overwrites a reserved leaf.
 */
export async function acknowledgeOnChainIndex(params: {
  vault: string;
  onChainIndex: number;
  store: DurableJournalStore;
}): Promise<void> {
  const journal = (await params.store.load(params.vault)) ?? { nextIndex: 0, leaves: {} };
  if (params.onChainIndex < journal.nextIndex) {
    throw new OneTimeKeyGuardError(
      "inconsistent",
      "on-chain index is behind the local journal; refusing to roll the one-time index backwards",
    );
  }
  if (journal.leaves[String(params.onChainIndex)]) {
    throw new OneTimeKeyGuardError(
      "conflict",
      "this leaf is already reserved locally; refusing to clear it",
    );
  }
  await params.store.save(params.vault, { ...journal, nextIndex: params.onChainIndex });
}

/**
 * Reserve `onChainIndex` for `message`, persist the journal, then call `produce`.
 * `produce` is the only place a WOTS+ signature may be created.
 */
export async function signGuardedLeaf<T>(params: {
  vault: string;
  onChainIndex: number;
  maxSignatures: number;
  action: VaultAction;
  message: Uint8Array;
  store: DurableJournalStore;
  destination: string;
  amountLamports: bigint;
  produce: (index: number) => T;
}): Promise<{ index: number; signature: T; message: Uint8Array }> {
  if (!Number.isInteger(params.onChainIndex) || params.onChainIndex < 0 || params.onChainIndex >= params.maxSignatures) {
    throw new OneTimeKeyGuardError("range", `leaf ${params.onChainIndex} is outside the tree`);
  }
  const index = params.onChainIndex;
  if (params.action === "spend" && index + 1 >= params.maxSignatures) {
    throw new OneTimeKeyGuardError(
      "last-leaf",
      `refusing to spend with leaf ${index}: the last leaf (${params.maxSignatures - 1}) is reserved for close`,
    );
  }

  const journal = (await params.store.load(params.vault)) ?? { nextIndex: 0, leaves: {} };
  if (journal.nextIndex < index) {
    throw new OneTimeKeyGuardError(
      "behind",
      `refusing to sign: local next index ${journal.nextIndex} is behind on-chain current_index ${index}. An old backup may have been restored. Signing could reuse a one-time key.`,
    );
  }
  if (journal.nextIndex > index + 1) {
    throw new OneTimeKeyGuardError(
      "ahead",
      `refusing to sign: local next index ${journal.nextIndex} is more than one ahead of on-chain index ${index}`,
    );
  }

  const hash = messageHashHex(params.message);
  const prev = journal.leaves[String(index)];
  if (prev && prev !== hash) {
    throw new OneTimeKeyGuardError(
      "conflict",
      `refusing to sign leaf ${index}: it was already reserved for a different message. Signing again would leak the one-time key.`,
    );
  }
  if (!prev) {
    if (journal.nextIndex !== index) {
      throw new OneTimeKeyGuardError(
        "inconsistent",
        `refusing to sign leaf ${index}: local next index is ${journal.nextIndex} but this leaf was not reserved`,
      );
    }
    const next: LeafJournal = {
      nextIndex: index + 1,
      leaves: { ...journal.leaves, [String(index)]: hash },
      pending: {
        index,
        action: params.action,
        destination: params.destination,
        amountLamports: params.amountLamports.toString(),
        messageHash: hash,
      },
    };
    // Durable write completes before any WOTS+ signature is produced.
    await params.store.save(params.vault, next);
  }

  return { index, signature: params.produce(index), message: params.message };
}
