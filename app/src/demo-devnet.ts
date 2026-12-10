import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Keypair, LAMPORTS_PER_SOL, PublicKey } from "@solana/web3.js";
import { StatefulVaultClient } from "./client.js";
import { StatefulPqKeypair } from "./pq-signer.js";

/**
 * ============================================================================
 * Solana Devnet End-to-End Demo Script
 * Solana Devnet Uctan Uca Demo Betigi
 * ============================================================================
 *
 * EN:
 * Connects to Solana Devnet (or `SOLANA_RPC_URL`), initializes a SHRINCS-style
 * stateful PQ vault, deposits SOL, executes a spend, demonstrates on-chain
 * index recovery, and executes a second spend with the recovered keypair.
 *
 * TR:
 * Solana Devnet'e (veya `SOLANA_RPC_URL` adresine) baglanir, durumlu PQ kasasi
 * olusturur, SOL yatirir, harcama yapar, zincir ustunden indeks kurtarmayi
 * gosterir ve kurtarilan anahtarla ikinci bir harcama yapar.
 *
 * Environment variables / Ortam degiskenleri:
 *   SOLANA_RPC_URL   - Default: https://api.devnet.solana.com
 *   PROGRAM_ID       - Optional override for your deployed Program ID
 *   WALLET_PATH      - Optional path to Solana keypair JSON (default: ~/.config/solana/id.json)
 */

function loadOrGenerateWallet(): { keypair: Keypair; ephemeral: boolean } {
  const walletPath =
    process.env.WALLET_PATH ?? path.join(os.homedir(), ".config", "solana", "id.json");

  if (fs.existsSync(walletPath)) {
    const raw = JSON.parse(fs.readFileSync(walletPath, "utf8")) as number[];
    return { keypair: Keypair.fromSecretKey(Uint8Array.from(raw)), ephemeral: false };
  }

  return { keypair: Keypair.generate(), ephemeral: true };
}

async function main(): Promise<void> {
  const rpcUrl = process.env.SOLANA_RPC_URL ?? "https://api.devnet.solana.com";
  const programIdOverride = process.env.PROGRAM_ID
    ? new PublicKey(process.env.PROGRAM_ID)
    : undefined;

  const { keypair: owner, ephemeral } = loadOrGenerateWallet();
  const client = StatefulVaultClient.connect(rpcUrl, owner, programIdOverride);
  const pdas = client.derivePdas(owner.publicKey);

  console.log("=== Stateful PQ Vault — Solana Devnet Client ===");
  console.log(`RPC URL        : ${rpcUrl}`);
  console.log(`Program ID     : ${client.programId.toBase58()}`);
  console.log(`Owner Pubkey   : ${owner.publicKey.toBase58()} (${ephemeral ? "ephemeral" : "file"})`);
  console.log(`VaultState PDA : ${pdas.vaultStatePda.toBase58()}`);
  console.log(`Vault PDA      : ${pdas.vaultPda.toBase58()}\n`);

  // Check if program is deployed on target cluster
  // Programin hedef agda deploy edilip edilmedigini kontrol et
  const programAccount = await client.provider.connection.getAccountInfo(client.programId);
  if (!programAccount || !programAccount.executable) {
    console.log(
      "Program is not yet deployed at this Program ID on the target cluster.\n" +
        "Program bu Program ID ile hedef agda henuz deploy edilmemis.\n\n" +
        "Deploy steps / Deploy adimlari:\n" +
        "  1. anchor build\n" +
        "  2. anchor keys sync\n" +
        "  3. anchor deploy --provider.cluster devnet\n" +
        "  4. PROGRAM_ID=<your-program-id> pnpm --filter @workspace/stateful-vault-client run devnet\n"
    );
    return;
  }

  // Ensure owner has devnet SOL / Owner hesabinda devnet SOL oldugundan emin ol
  const balance = await client.provider.connection.getBalance(owner.publicKey);
  if (balance < 0.1 * LAMPORTS_PER_SOL) {
    console.log("Wallet needs ~0.1 SOL on this cluster (use https://faucet.solana.com for devnet).");
    return;
  }

  // 1. Generate PQ keypair (depth = 4 -> 16 signatures)
  const depth = 4;
  const pqKeypair = StatefulPqKeypair.generate(depth);
  // Separate PQ + secp256k1 seeds (default). Back both up offline, ideally in different places.
  const seedBackup = pqKeypair.backup();

  // 2. Initialize vault
  console.log("[1] Initializing vault on devnet...");
  const initRes = await client.initialize(pqKeypair, owner);
  console.log(`    tx: ${initRes.txSignature}`);

  // 3. Deposit 0.05 SOL
  const depositLamports = 0.05 * LAMPORTS_PER_SOL;
  console.log("[2] Depositing 0.05 SOL into vault PDA...");
  const depTx = await client.deposit(
    pdas.vaultStatePda,
    pdas.vaultPda,
    depositLamports,
    owner
  );
  console.log(`    tx: ${depTx}`);

  // 4. Spend #0 (0.01 SOL)
  const recipient = Keypair.generate().publicKey;
  console.log(`[3] Spending 0.01 SOL to ${recipient.toBase58()} using PQ index 0...`);
  const spend0 = await client.spend({
    vaultStatePda: pdas.vaultStatePda,
    vaultPda: pdas.vaultPda,
    destination: recipient,
    amountLamports: 0.01 * LAMPORTS_PER_SOL,
    pqKeypair,
    payer: owner,
  });
  console.log(`    used index: ${spend0.usedIndex}, tx: ${spend0.txSignature}`);

  // 5. Recovery: discard local keypair, restore from seed + on-chain `VaultState.current_index`
  console.log("[4] Simulating recovery from on-chain VaultState.current_index...");
  const restoredKeypair = StatefulPqKeypair.fromBackup(seedBackup);
  const recovered = await client.recoverNextIndex(owner.publicKey, restoredKeypair);
  console.log(
    `    Recovered current_index = ${recovered.currentIndex} / ${recovered.maxSignatures}`
  );

  // 6. Spend #1 using recovered keypair
  console.log("[5] Spending 0.01 SOL using recovered PQ keypair...");
  const spend1 = await client.spend({
    vaultStatePda: pdas.vaultStatePda,
    vaultPda: pdas.vaultPda,
    destination: recipient,
    amountLamports: 0.01 * LAMPORTS_PER_SOL,
    pqKeypair: restoredKeypair,
    payer: owner,
  });
  console.log(`    used index: ${spend1.usedIndex}, tx: ${spend1.txSignature}`);

  // 7. PQ-authorized close: remaining SOL + rent to owner
  console.log("[6] Closing vault with a PQ signature...");
  const closeRes = await client.closeWithPq({
    vaultStatePda: pdas.vaultStatePda,
    vaultPda: pdas.vaultPda,
    destination: owner.publicKey,
    pqKeypair: restoredKeypair,
    payer: owner,
  });
  console.log(`    tx: ${closeRes.txSignature}`);
  console.log("\nDone! / Tamamlandi!");
}

main().catch((err) => {
  console.error("Devnet demo failed:", err);
  process.exit(1);
});
