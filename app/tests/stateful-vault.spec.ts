import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { CLASSICAL_SIG_LEN, deriveSecp256k1Secret, classicalPublicKey, signClassical, verifyClassical } from "../src/classical.js";
import {
  buildCloseMessage,
  buildSpendMessage,
  computeWotsDigits,
  KNOWN_GENESIS,
  signatureLength,
  SIG_VERSION_WOTS_V3,
  StatefulPqKeypair,
  verifyPqSignature,
  WOTS_LEN,
  type MessageDomain,
} from "../src/pq-signer.js";
import { FileUsedIndexStore, guardLeaf, MemoryUsedIndexStore, OneTimeKeyGuardError } from "../src/index-guard.js";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { deriveVaultPdas, Keypair, LAMPORTS_PER_SOL, PublicKey, StatefulVaultSimulator, VaultSimulationError } from "../src/simulator.js";

const code = (c: string) => (e: unknown) => e instanceof VaultSimulationError && e.code === c;

function setup(depth = 3) {
  const sim = new StatefulVaultSimulator();
  const owner = Keypair.generate();
  sim.airdrop(owner.publicKey, BigInt(5 * LAMPORTS_PER_SOL));
  const pq = StatefulPqKeypair.generate(depth);
  const pdas = sim.initialize({ owner: owner.publicKey, root: pq.publicKeyRoot, publicSeed: pq.publicSeed, depth: pq.depth, maxSigs: pq.maxSignatures, classicalPublicKey: pq.classicalPublicKey });
  return { sim, owner, pq, pdas };
}

/** Hybrid spend args: PQ + secp256k1 signatures over the same canonical message. */
function spendArgs(sim: StatefulVaultSimulator, pq: StatefulPqKeypair, vs: PublicKey, dest: PublicKey, amount: bigint, index: number, domain: MessageDomain = sim.domain) {
  const msg = buildSpendMessage(domain, vs, dest, amount, index);
  return { vaultStatePda: vs, destination: dest, amount, index, signature: pq.signAtIndex(index, msg), classicalSig: pq.signClassical(msg) };
}
function closeArgs(sim: StatefulVaultSimulator, pq: StatefulPqKeypair, vs: PublicKey, dest: PublicKey, index: number) {
  const msg = buildCloseMessage(sim.domain, vs, dest, index);
  return { vaultStatePda: vs, destination: dest, index, signature: pq.signAtIndex(index, msg), classicalSig: pq.signClassical(msg) };
}

describe("Hybrid (WOTS+ v3 + secp256k1) stateful PQ vault — signer + simulator", () => {
  it("v3 keypairs are deterministic, signatures verify, tampering fails", () => {
    const kp1 = StatefulPqKeypair.generate(4);
    const kp2 = StatefulPqKeypair.fromBackup(kp1.backup());
    assert.deepEqual(kp1.publicKeyRoot, kp2.publicKeyRoot);
    assert.deepEqual(kp1.publicSeed, kp2.publicSeed);
    assert.deepEqual(kp1.classicalPublicKey, kp2.classicalPublicKey);
    const msg = Buffer.from("hello");
    const { index, signature } = kp1.signNext(msg);
    assert.equal(signature[0], SIG_VERSION_WOTS_V3);
    assert.equal(signature.length, signatureLength(4));
    assert.equal(signature.length, 2274);
    assert.equal(signatureLength(10), 2466);
    assert.equal(computeWotsDigits(kp1.publicSeed, kp1.publicKeyRoot, 0, msg).length, WOTS_LEN);
    assert.equal(verifyPqSignature(kp1.publicKey, index, msg, signature).valid, true);
    assert.equal(verifyPqSignature(kp1.publicKey, index, Buffer.from("x"), signature).valid, false);
    assert.equal(verifyPqSignature(kp1.publicKey, 1, msg, signature).valid, false);
    assert.equal(verifyPqSignature({ root: kp1.publicKeyRoot, seed: Buffer.alloc(32, 7), depth: 4 }, index, msg, signature).valid, false);
    const t1 = Buffer.from(signature); t1[10] ^= 0xff;
    assert.equal(verifyPqSignature(kp1.publicKey, index, msg, t1).valid, false);
    const t2 = Buffer.from(signature); t2[t2.length - 1] ^= 0xff;
    assert.equal(verifyPqSignature(kp1.publicKey, index, msg, t2).valid, false);
  });

  it("classical secp256k1 half: 65-byte recoverable low-s signatures, seed-derived and domain-separated", () => {
    const kp = StatefulPqKeypair.generate(2);
    const msg = Buffer.from("same-message");
    const sig = kp.signClassical(msg);
    assert.equal(sig.length, CLASSICAL_SIG_LEN);
    assert.equal(kp.classicalPublicKey.length, 64);
    assert.equal(verifyClassical(kp.classicalPublicKey, msg, sig), true);
    assert.equal(verifyClassical(kp.classicalPublicKey, Buffer.from("other"), sig), false);
    const other = StatefulPqKeypair.generate(2);
    assert.equal(verifyClassical(other.classicalPublicKey, msg, sig), false);
    const bad = Buffer.from(sig); bad[5] ^= 1;
    assert.equal(verifyClassical(kp.classicalPublicKey, msg, bad), false);
    // one 32-byte backup restores the classical key too, and it differs from every PQ secret
    const restored = StatefulPqKeypair.fromBackup(kp.backup());
    assert.deepEqual(restored.classicalPublicKey, kp.classicalPublicKey);
    assert.deepEqual(classicalPublicKey(deriveSecp256k1Secret(kp.classicalSeed)), kp.classicalPublicKey);
    assert.deepEqual(signClassical(deriveSecp256k1Secret(kp.classicalSeed), msg), sig); // RFC6979 deterministic
    assert.notDeepEqual(deriveSecp256k1Secret(kp.classicalSeed), kp.masterSeed);
  });

  it("full lifecycle: deposit, hybrid spend, recover, spend, hybrid close", () => {
    const { sim, owner, pq, pdas } = setup(3);
    const recipient = Keypair.generate().publicKey;
    assert.equal(pdas.vaultStatePda.toBase58(), deriveVaultPdas(owner.publicKey).vaultStatePda.toBase58());
    sim.deposit({ depositor: owner.publicKey, vaultStatePda: pdas.vaultStatePda, amount: LAMPORTS_PER_SOL });
    const amt = BigInt(0.1 * LAMPORTS_PER_SOL);
    sim.spend(spendArgs(sim, pq, pdas.vaultStatePda, recipient, amt, 0));
    const restored = StatefulPqKeypair.fromBackup(pq.backup());
    restored.syncIndexFromChain(sim.fetchVaultState(pdas.vaultStatePda).currentIndex);
    assert.equal(restored.nextIndex, 1);
    sim.spend(spendArgs(sim, restored, pdas.vaultStatePda, recipient, amt, 1));
    assert.equal(sim.getBalance(recipient), 2n * amt);
    const dest = Keypair.generate().publicKey;
    const returned = sim.close(closeArgs(sim, restored, pdas.vaultStatePda, dest, 2));
    assert.equal(returned, BigInt(LAMPORTS_PER_SOL) - 2n * amt);
    assert.throws(() => sim.fetchVaultState(pdas.vaultStatePda), code("AccountNotInitialized"));
  });

  it("hybrid negatives: either half alone is not enough", () => {
    const { sim, pq, owner, pdas } = setup(3);
    sim.deposit({ depositor: owner.publicKey, vaultStatePda: pdas.vaultStatePda, amount: LAMPORTS_PER_SOL });
    const r = Keypair.generate().publicKey;
    const other = Keypair.generate().publicKey;
    const amt = BigInt(0.1 * LAMPORTS_PER_SOL);
    const good = spendArgs(sim, pq, pdas.vaultStatePda, r, amt, 0);
    // valid PQ + bad classical (garbage / other key / signature over a different message)
    const garbage = Buffer.from(good.classicalSig); garbage[3] ^= 1;
    assert.throws(() => sim.spend({ ...good, classicalSig: garbage }), code("InvalidClassicalSignature"));
    const attackerKey = StatefulPqKeypair.generate(1);
    const msg = buildSpendMessage(sim.domain, pdas.vaultStatePda, r, amt, 0);
    assert.throws(() => sim.spend({ ...good, classicalSig: attackerKey.signClassical(msg) }), code("InvalidClassicalSignature"));
    const otherMsg = buildSpendMessage(sim.domain, pdas.vaultStatePda, other, amt, 0);
    assert.throws(() => sim.spend({ ...good, classicalSig: pq.signClassical(otherMsg) }), code("InvalidClassicalSignature"));
    // valid classical + bad PQ (PQ signature over a different message)
    const badPq = pq.signAtIndex(0, otherMsg);
    assert.throws(() => sim.spend({ ...good, signature: badPq }), code("InvalidSignature"));
    // both valid => ok
    sim.spend(good);
    // close: same rules
    const c = closeArgs(sim, pq, pdas.vaultStatePda, owner.publicKey, 1);
    assert.throws(() => sim.close({ ...c, classicalSig: Buffer.alloc(65) }), code("InvalidClassicalSignature"));
    assert.throws(() => sim.close({ ...c, signature: pq.signAtIndex(1, otherMsg) }), code("InvalidSignature"));
    sim.close(c);
  });

  it("rejects replay, skip-ahead, front-running, cross-domain and spend-as-close", () => {
    const { sim, pq, owner, pdas } = setup(3);
    sim.deposit({ depositor: owner.publicKey, vaultStatePda: pdas.vaultStatePda, amount: LAMPORTS_PER_SOL });
    const r = Keypair.generate().publicKey;
    const attacker = Keypair.generate().publicKey;
    const amt = BigInt(0.1 * LAMPORTS_PER_SOL);
    const a0 = spendArgs(sim, pq, pdas.vaultStatePda, r, amt, 0);
    assert.throws(() => sim.spend({ ...a0, destination: attacker }), code("InvalidClassicalSignature"));
    sim.spend(a0);
    assert.throws(() => sim.spend(a0), code("InvalidSignatureIndex"));
    assert.throws(() => sim.spend(spendArgs(sim, pq, pdas.vaultStatePda, r, amt, 5)), code("InvalidSignatureIndex"));
    const mainnet = { programId: sim.programId, clusterTag: new PublicKey(KNOWN_GENESIS["mainnet-beta"]).toBuffer() };
    assert.throws(() => sim.spend(spendArgs(sim, pq, pdas.vaultStatePda, r, amt, 1, mainnet)), code("InvalidClassicalSignature"));
    const otherProg = { programId: Keypair.generate().publicKey, clusterTag: sim.domain.clusterTag };
    assert.throws(() => sim.spend(spendArgs(sim, pq, pdas.vaultStatePda, r, amt, 1, otherProg)), code("InvalidClassicalSignature"));
    const sp1 = spendArgs(sim, pq, pdas.vaultStatePda, r, amt, 1);
    assert.throws(() => sim.close({ vaultStatePda: pdas.vaultStatePda, destination: r, index: 1, signature: sp1.signature, classicalSig: sp1.classicalSig }), code("InvalidClassicalSignature"));
  });

  it("enforces tree depth: max_signatures <= 2^depth and auth-path length", () => {
    const sim = new StatefulVaultSimulator();
    const owner = Keypair.generate();
    const pq = StatefulPqKeypair.generate(2);
    const base = { owner: owner.publicKey, root: pq.publicKeyRoot, publicSeed: pq.publicSeed, classicalPublicKey: pq.classicalPublicKey };
    assert.throws(() => sim.initialize({ ...base, depth: 2, maxSigs: 5 }), code("MaxSignaturesExceedsTree"));
    assert.throws(() => sim.initialize({ ...base, depth: 0, maxSigs: 2 }), code("InvalidTreeDepth"));
    assert.throws(() => sim.initialize({ ...base, depth: 15, maxSigs: 2 }), code("InvalidTreeDepth"));
    assert.throws(() => sim.initialize({ ...base, depth: 2, maxSigs: 1 }), code("InvalidMaxSignatures"));
    assert.throws(() => sim.initialize({ ...base, classicalPublicKey: Buffer.alloc(64), depth: 2, maxSigs: 4 }), code("InvalidClassicalKey"));
    const pdas = sim.initialize({ ...base, depth: 2, maxSigs: 4 });
    sim.airdrop(owner.publicKey, BigInt(LAMPORTS_PER_SOL));
    sim.deposit({ depositor: owner.publicKey, vaultStatePda: pdas.vaultStatePda, amount: BigInt(LAMPORTS_PER_SOL) });
    const r = Keypair.generate().publicKey;
    const good = spendArgs(sim, pq, pdas.vaultStatePda, r, 1_000_000n, 0);
    const short = good.signature.subarray(0, good.signature.length - 32);
    assert.throws(() => sim.spend({ ...good, signature: short }), code("InvalidSignatureFormat"));
    const lied = Buffer.from(good.signature); lied[1] = 1;
    assert.throws(() => sim.spend({ ...good, signature: lied }), code("InvalidSignatureFormat"));
    sim.spend(good);
  });

  it("reserves the last leaf for close and enforces rent edge cases", () => {
    const { sim, pq, owner, pdas } = setup(1); // 2 leaves: index 0 spend, index 1 close-only
    const min = sim.rentExemptMin;
    assert.throws(() => sim.deposit({ depositor: owner.publicKey, vaultStatePda: pdas.vaultStatePda, amount: min - 1n }), code("VaultBelowRentExempt"));
    sim.deposit({ depositor: owner.publicKey, vaultStatePda: pdas.vaultStatePda, amount: 10n * min });
    const r = Keypair.generate().publicKey;
    assert.throws(() => sim.spend(spendArgs(sim, pq, pdas.vaultStatePda, r, 10n * min - 1n, 0)), code("VaultBelowRentExempt"));
    assert.throws(() => sim.spend(spendArgs(sim, pq, pdas.vaultStatePda, r, min - 1n, 0)), code("DestinationBelowRentExempt"));
    sim.spend(spendArgs(sim, pq, pdas.vaultStatePda, r, 10n * min, 0)); // drain to exactly 0 is fine
    assert.throws(() => sim.spend(spendArgs(sim, pq, pdas.vaultStatePda, r, 1n, 1)), code("LastIndexReservedForClose"));
    sim.close(closeArgs(sim, pq, pdas.vaultStatePda, owner.publicKey, 1));
  });

  it("separate seeds are the default; single-seed mode is opt-in; backups restore both", () => {
    const kp = StatefulPqKeypair.generate(2);
    assert.equal(kp.seedMode, "separate");
    assert.notDeepEqual(kp.classicalSeed, kp.masterSeed);
    // the secp256k1 key depends only on the classical seed, not on the PQ seed
    assert.deepEqual(classicalPublicKey(deriveSecp256k1Secret(kp.classicalSeed)), kp.classicalPublicKey);
    assert.notDeepEqual(classicalPublicKey(deriveSecp256k1Secret(kp.masterSeed)), kp.classicalPublicKey);
    const r = StatefulPqKeypair.fromSeeds(kp.masterSeed, kp.classicalSeed, 2);
    assert.deepEqual(r.publicKeyRoot, kp.publicKeyRoot);
    assert.deepEqual(r.classicalPublicKey, kp.classicalPublicKey);
    // PQ seed alone restores the PQ half but not the classical half (independent seeds)
    const pqOnly = StatefulPqKeypair.fromSeed(kp.masterSeed, 2);
    assert.deepEqual(pqOnly.publicKeyRoot, kp.publicKeyRoot);
    assert.notDeepEqual(pqOnly.classicalPublicKey, kp.classicalPublicKey);
    assert.throws(() => StatefulPqKeypair.fromSeeds(kp.masterSeed, kp.masterSeed, 2));
    const single = StatefulPqKeypair.generate(2, { seedMode: "single" });
    assert.equal(single.seedMode, "single");
    assert.deepEqual(single.classicalSeed, single.masterSeed);
    assert.deepEqual(StatefulPqKeypair.fromBackup(single.backup()).classicalPublicKey, single.classicalPublicKey);
    assert.equal(single.backup().classicalSeed, undefined);
  });

  it("Ed25519Owner mode: owner signer is the classical half (no secp256k1 sig)", () => {
    const sim = new StatefulVaultSimulator();
    const owner = Keypair.generate();
    const relayer = Keypair.generate().publicKey;
    const attacker = Keypair.generate().publicKey;
    sim.airdrop(owner.publicKey, BigInt(5 * LAMPORTS_PER_SOL));
    const pq = StatefulPqKeypair.generate(2);
    const base = { owner: owner.publicKey, root: pq.publicKeyRoot, publicSeed: pq.publicSeed, depth: 2, maxSigs: 4, classicalKind: "ed25519Owner" as const };
    assert.throws(() => sim.initialize({ ...base, classicalPublicKey: pq.classicalPublicKey }), code("InvalidClassicalKey"));
    const pdas = sim.initialize(base);
    sim.deposit({ depositor: owner.publicKey, vaultStatePda: pdas.vaultStatePda, amount: LAMPORTS_PER_SOL });
    const r = Keypair.generate().publicKey;
    const amt = BigInt(0.1 * LAMPORTS_PER_SOL);
    const msg = buildSpendMessage(sim.domain, pdas.vaultStatePda, r, amt, 0);
    const good = { vaultStatePda: pdas.vaultStatePda, destination: r, amount: amt, index: 0, signature: pq.signAtIndex(0, msg) };
    // valid PQ, owner not signing (only the relayer / an attacker signs) -> rejected
    assert.throws(() => sim.spend({ ...good, signers: [relayer] }), code("OwnerSignatureRequired"));
    assert.throws(() => sim.spend({ ...good, signers: [attacker] }), code("OwnerSignatureRequired"));
    assert.throws(() => sim.spend({ ...good }), code("OwnerSignatureRequired"));
    // owner signing, bad PQ -> rejected
    const badPq = pq.signAtIndex(0, buildSpendMessage(sim.domain, pdas.vaultStatePda, attacker, amt, 0));
    assert.throws(() => sim.spend({ ...good, signature: badPq, signers: [relayer, owner.publicKey] }), code("InvalidSignature"));
    // a secp256k1 signature is not part of this mode
    assert.throws(() => sim.spend({ ...good, classicalSig: pq.signClassical(msg), signers: [owner.publicKey] }), code("UnexpectedClassicalSignature"));
    sim.spend({ ...good, signers: [relayer, owner.publicKey] });
    const cm = buildCloseMessage(sim.domain, pdas.vaultStatePda, owner.publicKey, 1);
    const c = { vaultStatePda: pdas.vaultStatePda, destination: owner.publicKey, index: 1, signature: pq.signAtIndex(1, cm) };
    assert.throws(() => sim.close({ ...c, signers: [relayer] }), code("OwnerSignatureRequired"));
    assert.throws(() => sim.close({ ...c, signature: pq.signAtIndex(1, msg), signers: [owner.publicKey] }), code("InvalidSignature"));
    sim.close({ ...c, signers: [owner.publicKey] });
  });

  it("one-time-key guard: only the on-chain index, never a second message per leaf", () => {
    const vault = Keypair.generate().publicKey.toBase58();
    const m1 = Buffer.from("spend A"), m2 = Buffer.from("spend B");
    assert.throws(() => guardLeaf({ vault, index: 1, onChainIndex: 2, message: m1 }), OneTimeKeyGuardError); // stale (restored backup)
    assert.throws(() => guardLeaf({ vault, index: 3, onChainIndex: 2, message: m1 }), OneTimeKeyGuardError); // skip ahead
    guardLeaf({ vault, index: 2, onChainIndex: 2, message: m1 }); // chain-only guard
    const mem = new MemoryUsedIndexStore();
    guardLeaf({ vault, index: 2, onChainIndex: 2, message: m1, store: mem });
    guardLeaf({ vault, index: 2, onChainIndex: 2, message: m1, store: mem }); // identical retry is safe (deterministic)
    // tx never landed, index still 2 on-chain, but leaf 2 already signed m1: a different message is refused
    assert.throws(() => guardLeaf({ vault, index: 2, onChainIndex: 2, message: m2, store: mem }), OneTimeKeyGuardError);
    const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "pqv-")), "used.json");
    new FileUsedIndexStore(file).record(vault, 5, "aa");
    const reopened = new FileUsedIndexStore(file);
    assert.equal(reopened.get(vault, 5), "aa");
    assert.throws(() => guardLeaf({ vault, index: 5, onChainIndex: 5, message: m1, store: reopened }), OneTimeKeyGuardError);
  });
});
