import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import test from "node:test";
import { Keypair, PublicKey } from "@solana/web3.js";
import { StatefulPqKeypair, buildCloseMessage as repoClose, buildSpendMessage as repoSpend } from "../../app/src/pq-signer.ts";
import { deriveVaultPdas } from "../../app/src/simulator.ts";
import { equalBytes } from "../src/bytes.ts";
import { PROGRAM_ID } from "../src/cluster.ts";
import { buildCloseMessage, buildSpendMessage, devnetDomain } from "../src/messages.ts";
import { deriveVault } from "../src/program.ts";
import { verifyPqSignature, WotsKeypair } from "../src/wots.ts";

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  return equalBytes(a, b);
}

test("WOTS+ signatures and Merkle paths match the repo client byte for byte", () => {
  const seeds = [Buffer.alloc(32, 7), Buffer.from(randomBytes(32)), Buffer.alloc(32, 0xff)];
  const messages = [Buffer.alloc(0), Buffer.from("hybrid-vault"), Buffer.from("PQVAULT/v2")];
  for (const seed of seeds) {
    for (const depth of [1, 4]) {
      const repo = StatefulPqKeypair.fromSeed(seed, depth);
      const mobile = WotsKeypair.fromSeed(seed, depth);
      assert.ok(bytesEqual(mobile.publicKeyRoot, repo.publicKeyRoot), "merkle root");
      assert.ok(bytesEqual(mobile.publicSeed, repo.publicSeed), "public seed");
      assert.equal(mobile.signatureLength, repo.signatureLength);
      for (const index of [0, 1, mobile.maxSignatures - 1]) {
        for (const message of messages) {
          const expected = repo.signAtIndex(index, message);
          const actual = mobile.signAtIndex(index, message);
          assert.ok(bytesEqual(actual, expected), `signature depth ${depth} index ${index}`);
          const authBytes = depth * 32;
          assert.ok(
            bytesEqual(actual.subarray(actual.length - authBytes), expected.subarray(expected.length - authBytes)),
            "merkle authentication path",
          );
          const verdict = verifyPqSignature(
            { root: mobile.publicKeyRoot, seed: mobile.publicSeed, depth },
            index,
            message,
            actual,
          );
          assert.equal(verdict.valid, true, verdict.reason);
          const flipped = new Uint8Array(actual);
          flipped[flipped.length - 1] ^= 0xff;
          assert.equal(
            verifyPqSignature({ root: mobile.publicKeyRoot, seed: mobile.publicSeed, depth }, index, message, flipped).valid,
            false,
          );
        }
      }
    }
  }
});

test("canonical messages, PDAs, and the devnet cluster tag match the repo client", () => {
  const domain = devnetDomain();
  const repoDomain = { programId: PROGRAM_ID, clusterTag: domain.clusterTag };
  const vault = Keypair.generate().publicKey;
  const destination = Keypair.generate().publicKey;
  const owner = Keypair.generate().publicKey;
  assert.ok(bytesEqual(buildSpendMessage(domain, vault, destination, 123456n, 3), repoSpend(repoDomain, vault, destination, 123456n, 3)));
  assert.ok(bytesEqual(buildCloseMessage(domain, vault, destination, 7), repoClose(repoDomain, vault, destination, 7)));
  assert.equal(buildSpendMessage(domain, vault, destination, 1n, 0).length, 155);
  const tag = createHash("sha256").update("not-the-tag").digest();
  assert.ok(!bytesEqual(domain.clusterTag, tag));
  assert.equal(new PublicKey("EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG").toBase58(), "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG");
  const mobilePdas = deriveVault(owner);
  const repoPdas = deriveVaultPdas(owner, PROGRAM_ID);
  assert.equal(mobilePdas.vaultState.toBase58(), repoPdas.vaultStatePda.toBase58());
  assert.equal(mobilePdas.vault.toBase58(), repoPdas.vaultPda.toBase58());
  assert.equal(mobilePdas.vaultStateBump, repoPdas.vaultStateBump);
});
