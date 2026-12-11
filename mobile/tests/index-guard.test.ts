import assert from "node:assert/strict";
import test from "node:test";
import { equalBytes } from "../src/bytes.ts";
import {
  acknowledgeOnChainIndex,
  MemoryJournalStore,
  OneTimeKeyGuardError,
  signGuardedLeaf,
  type DurableJournalStore,
  type LeafJournal,
} from "../src/indexGuard.ts";
import { WotsKeypair } from "../src/wots.ts";

const vault = "vault:root";
const message = new TextEncoder().encode("spend-message");
const other = new TextEncoder().encode("other-message");

class OrderStore implements DurableJournalStore {
  events: string[] = [];
  data: LeafJournal | null = null;
  failSave = false;
  async load(): Promise<LeafJournal | null> {
    this.events.push("load");
    return this.data ? structuredClone(this.data) : null;
  }
  async save(_vault: string, journal: LeafJournal): Promise<void> {
    this.events.push("save");
    if (this.failSave) throw new Error("disk full");
    this.data = structuredClone(journal);
  }
}

test("the next leaf index is saved before any WOTS+ signature is produced", async () => {
  const store = new OrderStore();
  const keypair = WotsKeypair.fromSeed(new Uint8Array(32).fill(4), 2);
  let signed = false;
  const result = await signGuardedLeaf({
    vault,
    onChainIndex: 0,
    maxSignatures: 4,
    action: "spend",
    message,
    store,
    destination: "dest",
    amountLamports: 10n,
    produce: (index) => {
      signed = true;
      store.events.push("sign");
      assert.equal(store.data?.nextIndex, index + 1);
      assert.ok(store.data?.leaves["0"]);
      return keypair.signAtIndex(index, message);
    },
  });
  assert.equal(signed, true);
  assert.deepEqual(
    store.events.filter((event) => event === "save" || event === "sign"),
    ["save", "sign"],
  );
  assert.equal(result.index, 0);
  assert.equal(store.data?.nextIndex, 1);
});

test("a failed journal write produces no signature", async () => {
  const store = new OrderStore();
  store.failSave = true;
  await assert.rejects(
    () =>
      signGuardedLeaf({
        vault,
        onChainIndex: 0,
        maxSignatures: 4,
        action: "spend",
        message,
        store,
        destination: "dest",
        amountLamports: 10n,
        produce: () => {
          throw new Error("signature function must not run");
        },
      }),
    /disk full/,
  );
  assert.equal(store.events.includes("sign"), false);
  assert.equal(store.data, null);
});

test("refuses to sign when the local index is behind the chain", async () => {
  const store = new MemoryJournalStore();
  await store.save(vault, { nextIndex: 1, leaves: { "0": "aa".repeat(32) } });
  let calls = 0;
  await assert.rejects(
    () =>
      signGuardedLeaf({
        vault,
        onChainIndex: 4,
        maxSignatures: 16,
        action: "spend",
        message,
        store,
        destination: "dest",
        amountLamports: 1n,
        produce: () => {
          calls += 1;
          return new Uint8Array();
        },
      }),
    (error: unknown) => error instanceof OneTimeKeyGuardError && error.code === "behind",
  );
  assert.equal(calls, 0);
  const still = await store.load(vault);
  assert.equal(still?.nextIndex, 1);
});

test("a different message at a reserved leaf is refused and the same message retries byte-identically", async () => {
  const store = new MemoryJournalStore();
  const keypair = WotsKeypair.fromSeed(new Uint8Array(32).fill(9), 2);
  const sign = (body: Uint8Array) =>
    signGuardedLeaf({
      vault,
      onChainIndex: 0,
      maxSignatures: 4,
      action: "spend",
      message: body,
      store,
      destination: "dest",
      amountLamports: 5n,
      produce: (index) => keypair.signAtIndex(index, body),
    });
  const first = await sign(message);
  await assert.rejects(() => sign(other), (error: unknown) => error instanceof OneTimeKeyGuardError && error.code === "conflict");
  const retry = await sign(message);
  assert.ok(equalBytes(first.signature, retry.signature));
  assert.equal((await store.load(vault))?.nextIndex, 1);
});

test("the reserved last leaf can close and cannot spend", async () => {
  const store = new MemoryJournalStore();
  // Leaf 0 is already consumed on this device, matching a vault whose chain index is the last leaf.
  await store.save(vault, { nextIndex: 1, leaves: { "0": "ab".repeat(32) } });
  const keypair = WotsKeypair.fromSeed(new Uint8Array(32).fill(3), 1);
  await assert.rejects(
    () =>
      signGuardedLeaf({
        vault,
        onChainIndex: 1,
        maxSignatures: 2,
        action: "spend",
        message,
        store,
        destination: "dest",
        amountLamports: 1n,
        produce: () => keypair.signAtIndex(1, message),
      }),
    (error: unknown) => error instanceof OneTimeKeyGuardError && error.code === "last-leaf",
  );
  const closed = await signGuardedLeaf({
    vault,
    onChainIndex: 1,
    maxSignatures: 2,
    action: "close",
    message,
    store,
    destination: "dest",
    amountLamports: 0n,
    produce: (index) => keypair.signAtIndex(index, message),
  });
  assert.equal(closed.index, 1);
  const verdictOk = closed.signature.length === keypair.signatureLength;
  assert.equal(verdictOk, true);
});

test("an explicit acknowledge moves a restored journal forward and still refuses to roll it back", async () => {
  const store = new MemoryJournalStore();
  await store.save(vault, { nextIndex: 0, leaves: {} });
  await acknowledgeOnChainIndex({ vault, onChainIndex: 3, store });
  assert.equal((await store.load(vault))?.nextIndex, 3);
  const keypair = WotsKeypair.fromSeed(new Uint8Array(32).fill(5), 3);
  const signed = await signGuardedLeaf({
    vault,
    onChainIndex: 3,
    maxSignatures: 8,
    action: "spend",
    message,
    store,
    destination: "dest",
    amountLamports: 2n,
    produce: (index) => keypair.signAtIndex(index, message),
  });
  assert.equal(signed.index, 3);
  await assert.rejects(
    () => acknowledgeOnChainIndex({ vault, onChainIndex: 1, store }),
    (error: unknown) => error instanceof OneTimeKeyGuardError && error.code === "inconsistent",
  );
});
