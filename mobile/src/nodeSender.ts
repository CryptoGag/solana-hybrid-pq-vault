import {
  Connection,
  Keypair,
  Transaction,
  TransactionExpiredBlockheightExceededError,
} from "@solana/web3.js";
import { assertDevnetGenesis } from "./cluster";
import type { TxSender } from "./vaultClient";

/**
 * Devnet stand-in for Mobile Wallet Adapter. The phone build never imports this.
 * It signs with an in-memory keypair the same way a wallet would sign the
 * transactions the shared client builds. The keypair is not the WOTS+ seed.
 */
export function keypairSender(connection: Connection, keypair: Keypair): TxSender {
  return {
    publicKey: keypair.publicKey,
    async send(tx: Transaction): Promise<string> {
      assertDevnetGenesis(await connection.getGenesisHash());
      const instructions = tx.instructions;
      for (let attempt = 1; ; attempt++) {
        const { blockhash, lastValidBlockHeight } = await connection.getLatestBlockhash("confirmed");
        const attemptTx = new Transaction().add(...instructions);
        attemptTx.feePayer = keypair.publicKey;
        attemptTx.recentBlockhash = blockhash;
        attemptTx.sign(keypair);
        const raw = attemptTx.serialize();
        const sig = await connection.sendRawTransaction(raw, { preflightCommitment: "confirmed", skipPreflight: false });
        try {
          const res = await connection.confirmTransaction({ signature: sig, blockhash, lastValidBlockHeight }, "confirmed");
          if (res.value.err) {
            const txInfo = await connection.getTransaction(sig, { commitment: "confirmed", maxSupportedTransactionVersion: 0 });
            const logs = txInfo?.meta?.logMessages?.join("\n") ?? "";
            throw new Error(`transaction ${sig} failed: ${JSON.stringify(res.value.err)}\n${logs}`);
          }
          return sig;
        } catch (e) {
          if (!(e instanceof TransactionExpiredBlockheightExceededError) || attempt >= 3) throw e;
          const st = await connection.getSignatureStatus(sig, { searchTransactionHistory: true });
          if (st.value && !st.value.err) return sig;
        }
      }
    },
  };
}
