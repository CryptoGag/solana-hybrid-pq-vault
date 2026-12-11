/**
 * Devnet create → deposit → spend → close using the same modules as the phone.
 * The Ed25519 owner is an in-memory keypair standing in for Mobile Wallet Adapter.
 * No seed or keypair is written into the repo.
 */
import { writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Connection, Keypair, LAMPORTS_PER_SOL } from "@solana/web3.js";
import { assertDevnetGenesis, DEVNET_GENESIS, DEVNET_RPC, PROGRAM_ID } from "../src/cluster.ts";
import { FileJournalStore } from "../src/fileJournal.ts";
import { keypairSender } from "../src/nodeSender.ts";
import { remainingSpends } from "../src/program.ts";
import { MobileVaultClient } from "../src/vaultClient.ts";
import { WotsKeypair } from "../src/wots.ts";

const DEPTH = 4;
const DEPOSIT = 50_000_000n;
const SPEND = 10_000_000n;
/**
 * api.devnet.solana.com answers requestAirdrop with 410 and points at
 * faucet.solana.com, which requires a GitHub login. This public Devnet endpoint
 * still implements requestAirdrop. The signature is confirmed on DEVNET_RPC,
 * whose genesis hash was already checked, so a different cluster cannot fund us.
 */
const AIRDROP_RPC = "https://solana-devnet.g.alchemy.com/v2/demo";

async function airdrop(connection: Connection, owner: Keypair): Promise<void> {
  const faucet = new Connection(AIRDROP_RPC, "confirmed");
  let last = "";
  for (let attempt = 1; attempt <= 6; attempt++) {
    try {
      try {
        assertDevnetGenesis(await faucet.getGenesisHash());
      } catch (error) {
        if (error instanceof Error && error.name === "WrongClusterError") throw error;
      }
      const sig = await faucet.requestAirdrop(owner.publicKey, 1 * LAMPORTS_PER_SOL);
      const { blockhash, lastValidBlockHeight } = await connection.getLatestBlockhash("confirmed");
      const res = await connection.confirmTransaction({ signature: sig, blockhash, lastValidBlockHeight }, "confirmed");
      if (res.value.err) throw new Error(JSON.stringify(res.value.err));
      const balance = await connection.getBalance(owner.publicKey, "confirmed");
      if (balance > 0) return;
    } catch (error) {
      last = error instanceof Error ? error.message : String(error);
      await new Promise((resolve) => setTimeout(resolve, 2000 * attempt));
    }
  }
  throw new Error(`devnet airdrop failed: ${last}`);
}

async function main(): Promise<void> {
  const connection = new Connection(DEVNET_RPC, "confirmed");
  const genesis = await connection.getGenesisHash();
  assertDevnetGenesis(genesis);
  console.log(`genesis ${genesis}`);

  const owner = Keypair.generate();
  console.log(`airdropping to ${owner.publicKey.toBase58()}`);
  await airdrop(connection, owner);
  console.log("airdrop confirmed");

  const seed = new Uint8Array(32);
  crypto.getRandomValues(seed);
  const keypair = WotsKeypair.fromSeed(seed, DEPTH);
  const journalFile = join(tmpdir(), `pqvault-journal-${owner.publicKey.toBase58()}.json`);
  const client = new MobileVaultClient(connection, keypairSender(connection, owner), new FileJournalStore(journalFile));

  const created = await client.initialize(keypair);
  console.log(`initialize ${created.txSignature}`);
  const deposited = await client.deposit(DEPOSIT);
  console.log(`deposit ${deposited}`);
  const afterDeposit = await client.snapshot();
  if (!afterDeposit.state) throw new Error("vault missing after initialize");
  if (remainingSpends(afterDeposit.state.currentIndex, afterDeposit.state.maxSignatures) !== BigInt(keypair.maxSignatures - 1)) {
    throw new Error("remaining spends did not reserve the last leaf");
  }

  const spent = await client.spend(keypair, owner.publicKey, SPEND);
  console.log(`spend ${spent.txSignature}`);
  const afterSpend = await client.snapshot();
  if (afterSpend.state?.currentIndex !== 1n) throw new Error(`expected current_index 1, got ${afterSpend.state?.currentIndex}`);

  const closed = await client.close(keypair, owner.publicKey);
  console.log(`close ${closed.txSignature}`);
  const afterClose = await client.snapshot();
  if (afterClose.state) throw new Error("vault state account still exists after close");

  const result = {
    cluster: "devnet",
    genesis,
    expectedGenesis: DEVNET_GENESIS,
    programId: PROGRAM_ID.toBase58(),
    owner: owner.publicKey.toBase58(),
    vaultState: created.pdas.vaultState.toBase58(),
    vault: created.pdas.vault.toBase58(),
    depth: DEPTH,
    classicalKind: "ed25519Owner",
    runner: "node-mobile-modules",
    note: "Ed25519 owner signed by an in-memory keypair. The phone build sends the same transactions through Mobile Wallet Adapter. No seed is included.",
    initialize: created.txSignature,
    deposit: deposited,
    spend: spent,
    close: closed,
  };
  const out = join(tmpdir(), "pqvault-devnet-e2e.json");
  writeFileSync(out, JSON.stringify(result, null, 2));
  writeFileSync(new URL("../devnet-e2e-results.json", import.meta.url), JSON.stringify(result, null, 2));
  console.log(JSON.stringify(result, null, 2));
  console.log(`journal (message hashes only, not the seed): ${journalFile}`);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
