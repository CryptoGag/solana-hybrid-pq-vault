import { Connection, PublicKey, Transaction } from "@solana/web3.js";
import { equalBytes, toHex } from "./bytes";
import { assertDevnetGenesis } from "./cluster";
import { journalId, signGuardedLeaf, type DurableJournalStore } from "./indexGuard";
import { buildCloseMessage, buildSpendMessage, devnetDomain } from "./messages";
import {
  decodeVaultState,
  depositIx,
  deriveSigBuffer,
  deriveVault,
  initializeIx,
  planSignatureBuffer,
  type DecodedVaultState,
  type DerivedVault,
} from "./program";
import { signatureLength, WotsKeypair } from "./wots";

export interface TxSender {
  /** Fee payer and, on the phone, the Ed25519 vault owner. The secret never enters this object. */
  readonly publicKey: PublicKey;
  send(tx: Transaction): Promise<string>;
}

export interface FlowResult {
  usedIndex: number;
  bufferTxs: string[];
  txSignature: string;
}

export interface VaultSnapshot {
  pdas: DerivedVault;
  state: DecodedVaultState | null;
  balanceLamports: number;
}

/**
 * Phone-side client for the immutable Devnet program.
 * Every method checks the genesis hash before it signs or sends.
 * Spend and close reserve the WOTS+ leaf in `journal` before producing a signature,
 * then upload that signature through the on-chain buffer (it does not fit in one transaction).
 */
export class MobileVaultClient {
  constructor(
    readonly connection: Connection,
    readonly sender: TxSender,
    readonly journal: DurableJournalStore,
  ) {}

  private async gate(): Promise<void> {
    assertDevnetGenesis(await this.connection.getGenesisHash());
  }

  async snapshot(owner: PublicKey = this.sender.publicKey): Promise<VaultSnapshot> {
    const pdas = deriveVault(owner);
    const [info, balanceLamports] = await Promise.all([
      this.connection.getAccountInfo(pdas.vaultState, "confirmed"),
      this.connection.getBalance(pdas.vault, "confirmed"),
    ]);
    const state = info ? decodeVaultState(new Uint8Array(info.data)) : null;
    return { pdas, state, balanceLamports };
  }

  async initialize(keypair: WotsKeypair): Promise<{ txSignature: string; pdas: DerivedVault }> {
    await this.gate();
    const owner = this.sender.publicKey;
    const pdas = deriveVault(owner);
    const existing = await this.connection.getAccountInfo(pdas.vaultState, "confirmed");
    if (existing) throw new Error("this owner already has a vault");
    const tx = new Transaction().add(
      initializeIx({
        payer: owner,
        owner,
        vaultState: pdas.vaultState,
        vault: pdas.vault,
        root: keypair.publicKeyRoot,
        publicSeed: keypair.publicSeed,
        depth: keypair.depth,
        maxSignatures: BigInt(keypair.maxSignatures),
      }),
    );
    const txSignature = await this.send(tx);
    return { txSignature, pdas };
  }

  async deposit(amountLamports: bigint): Promise<string> {
    await this.gate();
    if (amountLamports <= 0n) throw new Error("deposit amount must be greater than zero");
    const snap = await this.snapshot();
    if (!snap.state) throw new Error("create a vault before depositing");
    const rent = BigInt(await this.connection.getMinimumBalanceForRentExemption(0));
    const after = BigInt(snap.balanceLamports) + amountLamports;
    if (after < rent) {
      throw new Error(`deposit must leave the vault rent-exempt (at least ${rent} lamports)`);
    }
    const tx = new Transaction().add(
      depositIx({
        depositor: this.sender.publicKey,
        vaultState: snap.pdas.vaultState,
        vault: snap.pdas.vault,
        amount: amountLamports,
      }),
    );
    return this.send(tx);
  }

  async spend(keypair: WotsKeypair, destination: PublicKey, amountLamports: bigint): Promise<FlowResult> {
    if (amountLamports <= 0n) throw new Error("spend amount must be greater than zero");
    return this.authorized("spend", keypair, destination, amountLamports);
  }

  async close(keypair: WotsKeypair, destination: PublicKey): Promise<FlowResult> {
    return this.authorized("close", keypair, destination, 0n);
  }

  private async authorized(
    action: "spend" | "close",
    keypair: WotsKeypair,
    destination: PublicKey,
    amountLamports: bigint,
  ): Promise<FlowResult> {
    await this.gate();
    const owner = this.sender.publicKey;
    const snap = await this.snapshot(owner);
    if (!snap.state) throw new Error("no vault for this owner");
    const state = snap.state;
    if (!state.owner.equals(owner)) throw new Error("vault owner is not the connected wallet");
    if (state.classicalKind !== "ed25519Owner") {
      throw new Error("this app only supports Ed25519Owner vaults (Seed Vault has no secp256k1 key)");
    }
    if (!equalBytes(state.publicKeyRoot, keypair.publicKeyRoot) || !equalBytes(state.publicSeed, keypair.publicSeed)) {
      throw new Error("the seed on this phone does not match the vault's post-quantum key");
    }
    if (keypair.depth !== state.depth || BigInt(keypair.maxSignatures) !== state.maxSignatures) {
      throw new Error("local tree depth does not match the vault");
    }
    if (signatureLength(state.depth) !== keypair.signatureLength) {
      throw new Error("signature length does not match the vault depth");
    }
    if (destination.equals(snap.pdas.vault) || destination.equals(snap.pdas.vaultState)) {
      throw new Error("destination must not be the vault");
    }
    const rent = BigInt(await this.connection.getMinimumBalanceForRentExemption(0));
    if (action === "spend") {
      const balance = BigInt(snap.balanceLamports);
      if (balance < amountLamports) throw new Error("vault balance is below the spend amount");
      const remaining = balance - amountLamports;
      if (remaining !== 0n && remaining < rent) {
        throw new Error("spend would leave the vault below the rent-exempt minimum");
      }
    }

    const domain = devnetDomain();
    const index = Number(state.currentIndex);
    const message =
      action === "spend"
        ? buildSpendMessage(domain, snap.pdas.vaultState, destination, amountLamports, index)
        : buildCloseMessage(domain, snap.pdas.vaultState, destination, index);

    const { signature, index: usedIndex } = await signGuardedLeaf({
      vault: journalId(snap.pdas.vaultState.toBase58(), toHex(keypair.publicKeyRoot)),
      onChainIndex: index,
      maxSignatures: Number(state.maxSignatures),
      action,
      message,
      store: this.journal,
      destination: destination.toBase58(),
      amountLamports,
      produce: (leaf) => keypair.signAtIndex(leaf, message),
    });

    const sigBuffer = await this.connection.getAccountInfo(deriveSigBuffer(snap.pdas.vaultState, owner), "confirmed");
    const plan = planSignatureBuffer({
      action,
      payer: owner,
      owner,
      vaultState: snap.pdas.vaultState,
      vault: snap.pdas.vault,
      destination,
      signature,
      amount: amountLamports,
      index: BigInt(usedIndex),
      closeStaleBuffer: sigBuffer !== null,
    });

    const bufferTxs: string[] = [];
    for (const ixs of plan.transactions) {
      bufferTxs.push(await this.send(new Transaction().add(...ixs)));
    }
    const txSignature = await this.send(new Transaction().add(...plan.finalWithBudget));
    return { usedIndex, bufferTxs, txSignature };
  }

  private async send(tx: Transaction): Promise<string> {
    await this.gate();
    return this.sender.send(tx);
  }
}
