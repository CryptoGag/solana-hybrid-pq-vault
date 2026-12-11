import { PublicKey } from "@solana/web3.js";

/** Immutable Devnet program. Do not point this at any other cluster. */
export const PROGRAM_ID = new PublicKey("GaKVZ4SNZTMFq9VZoucn925aHCe6mVrT4PQjHK1AoP1b");

/** Solana Devnet genesis hash. Checked before any transaction is signed or sent. */
export const DEVNET_GENESIS = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG";

export const DEVNET_RPC = "https://api.devnet.solana.com";

export class WrongClusterError extends Error {
  constructor(genesisHash: string) {
    super(
      `Refusing to send: cluster genesis ${genesisHash} is not Solana Devnet (${DEVNET_GENESIS}). This app is Devnet-only.`,
    );
    this.name = "WrongClusterError";
  }
}

/** Throws unless `genesisHash` is the Devnet genesis hash. */
export function assertDevnetGenesis(genesisHash: string): void {
  if (genesisHash !== DEVNET_GENESIS) throw new WrongClusterError(genesisHash);
}
