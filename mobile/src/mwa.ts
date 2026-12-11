import { transact, type Web3MobileWallet } from "@solana-mobile/mobile-wallet-adapter-protocol-web3js";
import { Connection, PublicKey, Transaction } from "@solana/web3.js";
import { assertDevnetGenesis } from "./cluster";
import type { TxSender } from "./vaultClient";

/**
 * Solana Mobile Wallet Adapter. The Ed25519 owner key stays in the wallet
 * (Seed Vault on a Seeker). This module only ever sees the public key and
 * signed transactions.
 */

export const APP_IDENTITY = {
  name: "Hybrid PQ Vault",
  uri: "https://github.com/CryptoGag/solana-hybrid-pq-vault",
  icon: "favicon.ico",
};

const CHAIN = "solana:devnet";

export interface WalletAccount {
  address: string;
  display_address?: string;
}

function bytesFromBase64(b64: string): Uint8Array {
  const bin = globalThis.atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** MWA account addresses are base64. `display_address` is the base58 form when the wallet sends it. */
export function accountToPublicKey(account: WalletAccount): PublicKey {
  if (account.display_address) {
    try {
      return new PublicKey(account.display_address);
    } catch {
      // Fall through to the base64 address.
    }
  }
  const raw = bytesFromBase64(account.address);
  if (raw.length !== 32) throw new Error("wallet account address is not a 32-byte public key");
  return new PublicKey(raw);
}

async function authorize(wallet: Web3MobileWallet, authToken?: string) {
  const result = await wallet.authorize({
    chain: CHAIN,
    identity: APP_IDENTITY,
    auth_token: authToken,
  });
  const account = result.accounts[0];
  if (!account) throw new Error("the wallet did not share an account");
  return { publicKey: accountToPublicKey(account), authToken: result.auth_token };
}

export async function connectWallet(): Promise<{ publicKey: PublicKey; authToken: string }> {
  return transact((wallet) => authorize(wallet));
}

async function confirmSignature(connection: Connection, signature: string): Promise<void> {
  for (let i = 0; i < 45; i++) {
    const status = await connection.getSignatureStatuses([signature]);
    const value = status.value[0];
    if (value?.err) throw new Error(`transaction ${signature} failed: ${JSON.stringify(value.err)}`);
    if (value && (value.confirmationStatus === "confirmed" || value.confirmationStatus === "finalized")) return;
    await new Promise((resolve) => setTimeout(resolve, 1000));
  }
  throw new Error(`timed out waiting for confirmation of ${signature}`);
}

/** Each call opens a wallet session, asks the user to approve one transaction, and confirms it. */
export function mwaSender(connection: Connection, publicKey: PublicKey, authToken: string): TxSender {
  return {
    publicKey,
    async send(tx: Transaction): Promise<string> {
      assertDevnetGenesis(await connection.getGenesisHash());
      const { blockhash } = await connection.getLatestBlockhash("confirmed");
      tx.feePayer = publicKey;
      tx.recentBlockhash = blockhash;
      const signature = await transact(async (wallet) => {
        await authorize(wallet, authToken);
        const signatures = await wallet.signAndSendTransactions({
          transactions: [tx],
          commitment: "confirmed",
          skipPreflight: false,
        });
        const sig = signatures[0];
        if (!sig) throw new Error("the wallet did not return a transaction signature");
        return sig;
      });
      await confirmSignature(connection, signature);
      return signature;
    },
  };
}
