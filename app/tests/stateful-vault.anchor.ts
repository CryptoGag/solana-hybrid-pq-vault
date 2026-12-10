import assert from "node:assert/strict";
import fs from "node:fs";
import { describe, it, before } from "node:test";
import * as anchor from "@anchor-lang/core";
import { Keypair, LAMPORTS_PER_SOL, PublicKey, SystemProgram, Transaction } from "@solana/web3.js";
import { StatefulVaultClient } from "../src/client.js";
import { StatefulPqKeypair } from "../src/pq-signer.js";

/**
 * On-chain integration test (localnet via `anchor test`, or devnet via
 * ANCHOR_PROVIDER_URL=https://api.devnet.solana.com ANCHOR_WALLET=~/.config/solana/id.json).
 * Owners are fresh keypairs funded by the provider wallet (no faucet dependency).
 * Results (tx sigs, CU, tx sizes) are written to $RESULTS_FILE if set.
 */
const provider = anchor.AnchorProvider.env();
anchor.setProvider(provider);
const client = new StatefulVaultClient(provider);
const conn = provider.connection;
const isDevnet = conn.rpcEndpoint.includes("devnet");
const results: Record<string, unknown>[] = [];

function link(sig: string) {
  return isDevnet ? `https://explorer.solana.com/tx/${sig}?cluster=devnet` : sig;
}
async function cu(sig: string): Promise<number | null> {
  for (let i = 0; i < 10; i++) {
    const tx = await conn.getTransaction(sig, { commitment: "confirmed", maxSupportedTransactionVersion: 0 });
    if (tx?.meta) return tx.meta.computeUnitsConsumed ?? null;
    await new Promise((r) => setTimeout(r, 1000));
  }
  return null;
}
async function record(step: string, sig: string, extra: Record<string, unknown> = {}) {
  const row = { step, sig, link: link(sig), cu: await cu(sig), ...extra };
  results.push(row);
  console.log(JSON.stringify(row));
}
/** Retry once if a send times out waiting for confirmation (devnet drops txs occasionally). */
async function withRetry<T>(label: string, fn: () => Promise<T>): Promise<T> {
  try {
    return await fn();
  } catch (e) {
    if (!String((e as any)?.name ?? e).includes("TransactionExpired")) throw e;
    console.log(JSON.stringify({ step: label, note: "confirmation timeout, retrying once", sig: (e as any)?.signature }));
    await new Promise((r) => setTimeout(r, 3000));
    return await fn();
  }
}
async function fund(to: PublicKey, lamports: number) {
  const tx = new Transaction().add(SystemProgram.transfer({ fromPubkey: provider.wallet.publicKey, toPubkey: to, lamports }));
  return provider.sendAndConfirm(tx, []);
}
/** Return a throwaway owner's leftover SOL to the provider wallet. */
async function sweep(from: Keypair) {
  const bal = await conn.getBalance(from.publicKey);
  if (bal <= 5000) return;
  const tx = new Transaction().add(SystemProgram.transfer({ fromPubkey: from.publicKey, toPubkey: provider.wallet.publicKey, lamports: bal - 5000 }));
  tx.feePayer = from.publicKey;
  const { blockhash, lastValidBlockHeight } = await conn.getLatestBlockhash("confirmed");
  tx.recentBlockhash = blockhash;
  tx.sign(from); // only the throwaway owner signs; the provider wallet is just the recipient
  let sig: string | undefined;
  let error: string | undefined;
  try {
    sig = await conn.sendRawTransaction(tx.serialize());
    await conn.confirmTransaction({ signature: sig, blockhash, lastValidBlockHeight }, "confirmed");
  } catch (e) {
    error = String((e as any)?.message ?? e).slice(0, 200);
  }
  const after = await conn.getBalance(from.publicKey);
  const row = { step: "sweep throwaway owner -> provider wallet", swept: error ? 0 : bal - 5000, ownerBefore: bal, ownerLeft: after, error, sig, link: sig ? link(sig) : undefined };
  results.push(row);
  console.log(JSON.stringify(row));
  assert.equal(error, undefined, "sweep failed: " + error);
  assert.equal(after, 0, "owner should be fully swept");
}
async function expectFail(step: string, fn: () => Promise<unknown>, pattern: RegExp) {
  try {
    await fn();
  } catch (e) {
    const msg = String((e as any)?.message ?? e) + " " + JSON.stringify((e as any)?.logs ?? (e as any)?.transactionLogs ?? "");
    assert.match(msg, pattern, `${step}: unexpected error ${msg.slice(0, 400)}`);
    const row = { step, rejected: true, error: (msg.match(pattern) ?? [""])[0] };
    results.push(row);
    console.log(JSON.stringify(row));
    return;
  }
  assert.fail(`${step}: expected failure but tx succeeded`);
}

describe("stateful-vault (on-chain)", () => {
  after_all();

  it("depth-4 vault: init, deposit, spend, replay/rent/domain/forgery rejected, recover, PQ close", async () => {
    const owner = Keypair.generate();
    const recipient = Keypair.generate();
    const depth = 4;
    const pq = StatefulPqKeypair.generate(depth);
    const seedBackup = Buffer.from(pq.masterSeed);
    await fund(owner.publicKey, 0.05 * LAMPORTS_PER_SOL);

    await expectFail("initialize max_signatures > 2^depth (17 > 16)", () => client.initialize(pq, owner, 17), /MaxSignaturesExceedsTree|6014/);
    await expectFail("initialize max_signatures < 2", () => client.initialize(pq, owner, 1), /InvalidMaxSignatures|6000/);
    const { txSignature: initSig, pdas } = await client.initialize(pq, owner);
    await record("initialize(depth=4)", initSig, { vaultState: pdas.vaultStatePda.toBase58(), vault: pdas.vaultPda.toBase58() });
    const st0 = await client.fetchVaultState(pdas.vaultStatePda);
    assert.equal(st0.currentIndex, 0n);
    assert.equal(st0.maxSignatures, 16n);

    await expectFail("deposit below rent-exempt minimum", () => client.deposit(pdas.vaultStatePda, pdas.vaultPda, 1000, owner), /VaultBelowRentExempt|6011/);
    const dep = 0.02 * LAMPORTS_PER_SOL;
    await record("deposit 0.02 SOL", await client.deposit(pdas.vaultStatePda, pdas.vaultPda, dep, owner));
    assert.equal(await client.getVaultBalance(pdas.vaultPda), dep);

    const amt = 0.002 * LAMPORTS_PER_SOL;
    const s0 = await client.spend({ vaultStatePda: pdas.vaultStatePda, vaultPda: pdas.vaultPda, destination: recipient.publicKey, amountLamports: amt, pqKeypair: pq, payer: owner });
    assert.equal(s0.usedIndex, 0);
    for (const [i, b] of s0.bufferTxs.entries()) await record(`spend#0 sig buffer tx ${i}`, b);
    await record("spend index 0", s0.txSignature, { mode: s0.mode, sigBytes: pq.signatureLength, inlineTxBytesWouldBe: s0.inlineTxBytes });
    assert.equal(await conn.getBalance(recipient.publicKey), amt);

    await expectFail("replay index 0", () => client.spend({ vaultStatePda: pdas.vaultStatePda, vaultPda: pdas.vaultPda, destination: recipient.publicKey, amountLamports: amt, pqKeypair: pq, payer: owner, explicitIndex: 0 }), /InvalidSignatureIndex|0x1773|6003/);

    const restored = StatefulPqKeypair.fromSeed(seedBackup, depth);
    const rec = await client.recoverNextIndex(owner.publicKey, restored);
    assert.equal(rec.currentIndex, 1n);
    assert.equal(restored.nextIndex, 1);
    results.push({ step: "recover current_index", currentIndex: Number(rec.currentIndex), maxSignatures: Number(rec.maxSignatures) });

    const s1 = await client.spend({ vaultStatePda: pdas.vaultStatePda, vaultPda: pdas.vaultPda, destination: recipient.publicKey, amountLamports: amt, pqKeypair: restored, payer: owner });
    assert.equal(s1.usedIndex, 1);
    await record("spend index 1 (recovered keypair)", s1.txSignature, { mode: s1.mode, bufferTxs: s1.bufferTxs.length });

    const left = BigInt(await client.getVaultBalance(pdas.vaultPda));
    await expectFail("spend leaving dust (0 < remaining < rent min)", () => client.spend({ vaultStatePda: pdas.vaultStatePda, vaultPda: pdas.vaultPda, destination: recipient.publicKey, amountLamports: left - 1000n, pqKeypair: restored, payer: owner, explicitIndex: 2 }), /VaultBelowRentExempt|6011/);
    await expectFail("spend to fresh account below its rent minimum", () => client.spend({ vaultStatePda: pdas.vaultStatePda, vaultPda: pdas.vaultPda, destination: Keypair.generate().publicKey, amountLamports: 1000, pqKeypair: restored, payer: owner, explicitIndex: 2 }), /DestinationBelowRentExempt|6012/);
    // Wrong auth-path length vs the depth stored on-chain
    const goodLen = pq.signatureLength;
    const msg2 = await client.buildMessage("spend", pdas.vaultStatePda, recipient.publicKey, amt, 2);
    const sigIdx2 = restored.signAtIndex(2, msg2);
    const cls2 = restored.signClassical(msg2);
    await expectFail("auth path one node short (open_sig_buffer length check)", () => client.submitSignature({
      action: "spend", vaultStatePda: pdas.vaultStatePda, vaultPda: pdas.vaultPda, destination: recipient.publicKey,
      amount: new anchor.BN(amt), index: 2, signature: sigIdx2.subarray(0, goodLen - 32), classicalSig: cls2, payer: owner,
    }), /InvalidSignatureFormat|6005/);
    const lied = Buffer.from(sigIdx2); lied[1] = 3; // same length, header claims depth 3
    await expectFail("header depth != stored depth (verifier)", () => client.submitSignature({
      action: "spend", vaultStatePda: pdas.vaultStatePda, vaultPda: pdas.vaultPda, destination: recipient.publicKey,
      amount: new anchor.BN(amt), index: 2, signature: lied, classicalSig: cls2, payer: owner,
    }), /InvalidSignatureFormat|6005/);
    assert.equal((await client.fetchVaultState(pdas.vaultStatePda)).depth, 4);
    // ---- Hybrid negatives (index 2 is the next leaf; none of these may consume it) ----
    const spendBase = { vaultStatePda: pdas.vaultStatePda, vaultPda: pdas.vaultPda, destination: recipient.publicKey, amountLamports: amt, pqKeypair: restored, payer: owner, explicitIndex: 2 };
    const attackerPq = StatefulPqKeypair.generate(1);
    await expectFail("valid PQ + bad classical (signature from another secp256k1 key)", () => client.spend({ ...spendBase, classicalSigOverride: attackerPq.signClassical(msg2) }), /InvalidClassicalSignature|6015/);
    await expectFail("valid PQ + classical signature over a different message", () => client.spend({ ...spendBase, classicalMessageOverride: Buffer.from("a different message") }), /InvalidClassicalSignature|6015/);
    const badPq = restored.signAtIndex(2, Buffer.from("a different message"));
    await expectFail("valid classical + bad PQ (PQ signature over a different message)", () => client.submitSignature({
      action: "spend", vaultStatePda: pdas.vaultStatePda, vaultPda: pdas.vaultPda, destination: recipient.publicKey,
      amount: new anchor.BN(amt), index: 2, signature: badPq, classicalSig: cls2, payer: owner,
    }), /InvalidSignature|6006/);
    assert.equal((await client.fetchVaultState(pdas.vaultStatePda)).currentIndex, 2n);
    assert.deepEqual(Buffer.from((await client.fetchVaultState(pdas.vaultStatePda)).classicalPublicKey), restored.classicalPublicKey);
    await expectFail("skip ahead index 5", () => client.spend({ vaultStatePda: pdas.vaultStatePda, vaultPda: pdas.vaultPda, destination: recipient.publicKey, amountLamports: amt, pqKeypair: restored, payer: owner, explicitIndex: 5 }), /InvalidSignatureIndex|6003/);

    // Front-running: valid index-2 signature for recipient, resubmitted for attacker destination.
    const attacker = Keypair.generate().publicKey;
    const { buildSpendMessage, KNOWN_GENESIS } = await import("../src/pq-signer.js");
    const domain = await client.domain();
    const goodSig = restored.signAtIndex(2, buildSpendMessage(domain, pdas.vaultStatePda, recipient.publicKey, amt, 2));
    // Front-running: PQ signature for `recipient` replayed with the attacker as destination. The attacker can
    // sign the classical half over their own message only if they hold the secp256k1 key, so test both halves:
    const attackerMsg = await client.buildMessage("spend", pdas.vaultStatePda, attacker, amt, 2);
    await expectFail("destination substitution (both sigs were made for another recipient)", () => client.submitSignature({
      action: "spend", vaultStatePda: pdas.vaultStatePda, vaultPda: pdas.vaultPda, destination: attacker,
      amount: new anchor.BN(amt), index: 2, signature: goodSig, classicalSig: restored.signClassical(buildSpendMessage(domain, pdas.vaultStatePda, recipient.publicKey, amt, 2)), payer: owner,
    }), /InvalidClassicalSignature|6015/);
    await expectFail("destination substitution (attacker has a valid classical sig but only the stolen PQ sig)", () => client.submitSignature({
      action: "spend", vaultStatePda: pdas.vaultStatePda, vaultPda: pdas.vaultPda, destination: attacker,
      amount: new anchor.BN(amt), index: 2, signature: goodSig, classicalSig: restored.signClassical(attackerMsg), payer: owner,
    }), /InvalidSignature|6006/);
    // Domain separation: same vault/recipient/amount/index, signed for another cluster / program.
    await expectFail("cross-cluster signature (mainnet tag)", () => client.spend({ vaultStatePda: pdas.vaultStatePda, vaultPda: pdas.vaultPda, destination: recipient.publicKey, amountLamports: amt, pqKeypair: restored, payer: owner, explicitIndex: 2, domainOverride: { programId: domain.programId, clusterTag: new PublicKey(KNOWN_GENESIS["mainnet-beta"]).toBuffer() } }), /InvalidClassicalSignature|6015/);
    await expectFail("cross-program signature (other program id)", () => client.spend({ vaultStatePda: pdas.vaultStatePda, vaultPda: pdas.vaultPda, destination: recipient.publicKey, amountLamports: amt, pqKeypair: restored, payer: owner, explicitIndex: 2, domainOverride: { programId: Keypair.generate().publicKey, clusterTag: domain.clusterTag } }), /InvalidClassicalSignature|6015/);
    assert.equal((await client.fetchVaultState(pdas.vaultStatePda)).currentIndex, 2n);

    // Ed25519-only close: owner signs the tx but has no valid PQ signature.
    const forged = Buffer.from(restored.signAtIndex(2, Buffer.from("not-the-close-message")));
    await expectFail("Ed25519-only close (owner signer, no valid PQ or classical sig)", () => client.submitSignature({
      action: "close", vaultStatePda: pdas.vaultStatePda, vaultPda: pdas.vaultPda, destination: owner.publicKey,
      amount: new anchor.BN(0), index: 2, signature: forged, classicalSig: Buffer.alloc(65), payer: owner,
    }), /InvalidClassicalSignature|6015/);
    // Classical key compromised (attacker can forge secp256k1) but no PQ signature: close still rejected.
    const closeMsg2 = await client.buildMessage("close", pdas.vaultStatePda, owner.publicKey, 0, 2);
    await expectFail("close: valid classical sig + forged PQ sig", () => client.submitSignature({
      action: "close", vaultStatePda: pdas.vaultStatePda, vaultPda: pdas.vaultPda, destination: owner.publicKey,
      amount: new anchor.BN(0), index: 2, signature: forged, classicalSig: restored.signClassical(closeMsg2), payer: owner,
    }), /InvalidSignature|6006/);

    const c = await client.closeWithPq({ vaultStatePda: pdas.vaultStatePda, vaultPda: pdas.vaultPda, destination: owner.publicKey, pqKeypair: restored, payer: owner, explicitIndex: 2 });
    for (const [i, b] of c.bufferTxs.entries()) await record(`close sig buffer tx ${i}`, b);
    await record("close with PQ signature (index 2)", c.txSignature, { mode: c.mode });
    assert.equal(await client.getVaultBalance(pdas.vaultPda), 0);
    assert.equal(await conn.getAccountInfo(pdas.vaultStatePda), null);
    await sweep(owner);
  });

  it("depth-10 vault (2466-byte sig) uses the signature-buffer path", async () => {
    const owner = Keypair.generate();
    const recipient = Keypair.generate();
    const pq = StatefulPqKeypair.generate(10);
    await fund(owner.publicKey, 0.05 * LAMPORTS_PER_SOL);
    const { txSignature, pdas } = await withRetry("initialize(depth=10)", async () => {
      try {
        return await client.initialize(pq, owner);
      } catch (e) {
        // If the timed-out tx actually landed, the vault_state PDA now exists.
        if ((await conn.getAccountInfo(client.derivePdas(owner.publicKey).vaultStatePda))) {
          return { txSignature: (e as any)?.signature ?? "landed", pdas: client.derivePdas(owner.publicKey) };
        }
        throw e;
      }
    });
    await record("initialize(depth=10)", txSignature);
    await record("deposit 0.01 SOL", await client.deposit(pdas.vaultStatePda, pdas.vaultPda, 0.01 * LAMPORTS_PER_SOL, owner));
    const r = await client.spend({ vaultStatePda: pdas.vaultStatePda, vaultPda: pdas.vaultPda, destination: recipient.publicKey, amountLamports: 0.001 * LAMPORTS_PER_SOL, pqKeypair: pq, payer: owner });
    assert.equal(r.mode, "buffer");
    assert.equal(r.bufferTxs.length, 3, "open(+first chunk) + 2 writes => spend is the 4th tx");
    for (const [i, b] of r.bufferTxs.entries()) await record(`sig buffer tx ${i}`, b);
    await record("spend_from_buffer index 0", r.txSignature, { mode: r.mode, inlineTxBytesWouldBe: r.inlineTxBytes });
    assert.equal((await client.fetchVaultState(pdas.vaultStatePda)).currentIndex, 1n);
    assert.equal(await conn.getAccountInfo(client.deriveSigBuffer(pdas.vaultStatePda, owner.publicKey)), null);
    const c = await client.closeWithPq({ vaultStatePda: pdas.vaultStatePda, vaultPda: pdas.vaultPda, destination: owner.publicKey, pqKeypair: pq, payer: owner });
    for (const [i, b] of c.bufferTxs.entries()) await record(`close sig buffer tx ${i}`, b);
    await record("close_from_buffer (depth=10)", c.txSignature, { mode: c.mode });
    await sweep(owner);
  });
});

function after_all() {
  process.on("exit", () => {
    if (process.env.RESULTS_FILE) fs.writeFileSync(process.env.RESULTS_FILE, JSON.stringify(results, null, 2));
  });
}
