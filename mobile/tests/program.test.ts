import assert from "node:assert/strict";
import test from "node:test";
import BN from "bn.js";
import { Keypair } from "@solana/web3.js";
import { BorshInstructionCoder } from "../../app/node_modules/@anchor-lang/core/dist/esm/coder/borsh/instruction.js";
import { equalBytes } from "../src/bytes.ts";
import { assertDevnetGenesis, DEVNET_GENESIS, WrongClusterError } from "../src/cluster.ts";
import { MemoryJournalStore } from "../src/indexGuard.ts";
import {
  accountDiscriminator,
  anchorDiscriminator,
  closeFromBufferIx,
  decodeVaultState,
  initializeIx,
  MAX_TX_BYTES,
  planSignatureBuffer,
  serializedSize,
  spendFromBufferIx,
} from "../src/program.ts";
import { MobileVaultClient } from "../src/vaultClient.ts";
import { WotsKeypair } from "../src/wots.ts";

const idl = {
  instructions: [
    {
      name: "initialize",
      discriminator: Array.from(anchorDiscriminator("initialize")),
      args: [
        { name: "root", type: { array: ["u8", 32] } },
        { name: "public_seed", type: { array: ["u8", 32] } },
        { name: "depth", type: "u8" },
        { name: "max_sigs", type: "u64" },
        { name: "classical_kind", type: { defined: { name: "ClassicalKind" } } },
        { name: "classical_pubkey", type: { array: ["u8", 64] } },
      ],
    },
    {
      name: "spend_from_buffer",
      discriminator: Array.from(anchorDiscriminator("spend_from_buffer")),
      args: [
        { name: "amount", type: "u64" },
        { name: "index", type: "u64" },
        { name: "classical_sig", type: { option: { array: ["u8", 65] } } },
      ],
    },
    {
      name: "close_from_buffer",
      discriminator: Array.from(anchorDiscriminator("close_from_buffer")),
      args: [
        { name: "index", type: "u64" },
        { name: "classical_sig", type: { option: { array: ["u8", 65] } } },
      ],
    },
  ],
  types: [
    {
      name: "ClassicalKind",
      type: { kind: "enum", variants: [{ name: "Secp256k1" }, { name: "Ed25519Owner" }] },
    },
  ],
};

test("devnet genesis gate refuses every other cluster", () => {
  assert.doesNotThrow(() => assertDevnetGenesis(DEVNET_GENESIS));
  assert.throws(() => assertDevnetGenesis("5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"), WrongClusterError);
  assert.throws(() => assertDevnetGenesis("EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBH"), WrongClusterError);
});

test("the client refuses to send on a non-devnet genesis before signing", async () => {
  let sends = 0;
  const owner = Keypair.generate().publicKey;
  const connection = {
    async getGenesisHash() {
      return "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d";
    },
  };
  const client = new MobileVaultClient(connection as never, {
    publicKey: owner,
    async send() {
      sends += 1;
      return "nope";
    },
  }, new MemoryJournalStore());
  const keypair = WotsKeypair.fromSeed(new Uint8Array(32).fill(1), 1);
  await assert.rejects(() => client.spend(keypair, owner, 1n), WrongClusterError);
  await assert.rejects(() => client.initialize(keypair), WrongClusterError);
  assert.equal(sends, 0);
});

test("instruction bytes match Anchor's coder and buffer transactions fit", () => {
  const coder = new BorshInstructionCoder(idl as never);
  const payer = Keypair.generate().publicKey;
  const owner = payer;
  const vaultState = Keypair.generate().publicKey;
  const vault = Keypair.generate().publicKey;
  const destination = Keypair.generate().publicKey;
  const root = new Uint8Array(32).fill(9);
  const seed = new Uint8Array(32).fill(8);
  const init = initializeIx({ payer, owner, vaultState, vault, root, publicSeed: seed, depth: 4, maxSignatures: 16n });
  const encodedInit = coder.encode("initialize", {
    root: Array.from(root),
    public_seed: Array.from(seed),
    depth: 4,
    max_sigs: new BN(16),
    classical_kind: { Ed25519Owner: {} },
    classical_pubkey: Array.from(new Uint8Array(64)),
  });
  assert.ok(equalBytes(init.data, encodedInit), `init ${Buffer.from(init.data).toString("hex")} vs ${encodedInit.toString("hex")}`);
  assert.equal(init.keys[1].pubkey.toBase58(), owner.toBase58());
  assert.equal(init.keys[1].isSigner, true);

  const spend = spendFromBufferIx({
    payer,
    owner,
    vaultState,
    vault,
    destination,
    sigBuffer: Keypair.generate().publicKey,
    amount: 1000n,
    index: 2n,
  });
  const encodedSpend = coder.encode("spend_from_buffer", { amount: new BN(1000), index: new BN(2), classical_sig: null });
  assert.ok(equalBytes(spend.data, encodedSpend));
  assert.equal(spend.keys[5].isSigner, true);
  assert.equal(spend.keys[5].pubkey.equals(owner), true);
  assert.equal(spend.keys.some((key) => key.pubkey.equals(vaultState) && key.isWritable), true);

  const close = closeFromBufferIx({
    payer,
    owner,
    vaultState,
    vault,
    destination,
    sigBuffer: Keypair.generate().publicKey,
    index: 15n,
  });
  const encodedClose = coder.encode("close_from_buffer", { index: new BN(15), classical_sig: null });
  assert.ok(equalBytes(close.data, encodedClose));

  const signature = new Uint8Array(2146 + 32 * 4).fill(7);
  signature[0] = 3;
  signature[1] = 4;
  const plan = planSignatureBuffer({
    action: "spend",
    payer,
    owner,
    vaultState,
    vault,
    destination,
    signature,
    amount: 1000n,
    index: 0n,
    closeStaleBuffer: false,
  });
  for (const ixs of plan.transactions) {
    assert.ok(serializedSize(ixs, payer) <= MAX_TX_BYTES);
  }
  assert.ok(serializedSize(plan.finalWithBudget, payer) <= MAX_TX_BYTES);
  assert.ok(plan.transactions.length >= 3);
});

test("VaultState discriminator and layout round-trip the v4 fields", () => {
  const owner = Keypair.generate().publicKey;
  const root = new Uint8Array(32).fill(1);
  const seed = new Uint8Array(32).fill(2);
  const body = Buffer.alloc(8 + 32 + 32 + 32 + 8 + 8 + 1 + 64 + 1 + 1 + 1);
  body.set(accountDiscriminator("VaultState"), 0);
  body.set(owner.toBytes(), 8);
  body.set(root, 40);
  body.set(seed, 72);
  body.writeBigUInt64LE(3n, 104);
  body.writeBigUInt64LE(16n, 112);
  body[120] = 4;
  body[185] = 1;
  body[186] = 254;
  body[187] = 253;
  const decoded = decodeVaultState(body);
  assert.equal(decoded.owner.toBase58(), owner.toBase58());
  assert.ok(equalBytes(decoded.publicKeyRoot, root));
  assert.ok(equalBytes(decoded.publicSeed, seed));
  assert.equal(decoded.currentIndex, 3n);
  assert.equal(decoded.maxSignatures, 16n);
  assert.equal(decoded.depth, 4);
  assert.equal(decoded.classicalKind, "ed25519Owner");
  assert.equal(decoded.bump, 254);
  assert.equal(decoded.vaultBump, 253);
  assert.equal(decoded.classicalPubkey.every((b) => b === 0), true);
});
