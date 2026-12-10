import { Keypair, LAMPORTS_PER_SOL } from "@solana/web3.js";
import { buildCloseMessage, buildSpendMessage, StatefulPqKeypair } from "./pq-signer.js";
import { StatefulVaultSimulator, VaultSimulationError } from "./simulator.js";

/** Simulation demo (no validator). Run: npx tsx src/demo-simulation.ts */
const sol = (l: bigint) => `${(Number(l) / LAMPORTS_PER_SOL).toFixed(4)} SOL`;

const sim = new StatefulVaultSimulator();
const owner = Keypair.generate();
const recipient = Keypair.generate().publicKey;
const attacker = Keypair.generate().publicKey;
sim.airdrop(owner.publicKey, BigInt(5 * LAMPORTS_PER_SOL));

const pq = StatefulPqKeypair.generate(4);
console.log(`WOTS+ v3 key: 16 leaves, signature ${pq.signatureLength} bytes`);
const pdas = sim.initialize({ owner: owner.publicKey, root: pq.publicKeyRoot, publicSeed: pq.publicSeed, depth: pq.depth, maxSigs: pq.maxSignatures, classicalPublicKey: pq.classicalPublicKey });
sim.deposit({ depositor: owner.publicKey, vaultStatePda: pdas.vaultStatePda, amount: LAMPORTS_PER_SOL });

const amt = BigInt(0.25 * LAMPORTS_PER_SOL);
const s0 = pq.signNext(buildSpendMessage(sim.domain, pdas.vaultStatePda, recipient, amt, 0));
try {
  sim.spend({ vaultStatePda: pdas.vaultStatePda, destination: attacker, amount: amt, index: 0, signature: s0.signature, classicalSig: pq.signClassical(buildSpendMessage(sim.domain, pdas.vaultStatePda, recipient, amt, 0)) });
} catch (e) {
  console.log("front-running blocked:", (e as VaultSimulationError).code);
}
const m0 = buildSpendMessage(sim.domain, pdas.vaultStatePda, recipient, amt, 0);
sim.spend({ vaultStatePda: pdas.vaultStatePda, destination: recipient, amount: amt, index: 0, signature: s0.signature, classicalSig: pq.signClassical(m0) });
console.log("spent 0.25 SOL, recipient:", sol(sim.getBalance(recipient)));

const restored = StatefulPqKeypair.fromBackup(pq.backup()); // separate PQ + secp256k1 seeds
restored.syncIndexFromChain(sim.fetchVaultState(pdas.vaultStatePda).currentIndex);
console.log("recovered next index:", restored.nextIndex);

const cm = buildCloseMessage(sim.domain, pdas.vaultStatePda, owner.publicKey, restored.nextIndex);
const c = restored.signNext(cm);
console.log("Hybrid close returned:", sol(sim.close({ vaultStatePda: pdas.vaultStatePda, destination: owner.publicKey, index: c.index, signature: c.signature, classicalSig: restored.signClassical(cm) })));
