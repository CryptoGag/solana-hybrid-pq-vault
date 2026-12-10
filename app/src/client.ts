import * as anchor from "@anchor-lang/core";
import { BN, Program } from "@anchor-lang/core";
import {
  ComputeBudgetProgram,
  Connection,
  Keypair,
  PublicKey,
  SystemProgram,
  Transaction,
  TransactionExpiredBlockheightExceededError,
  type TransactionInstruction,
} from "@solana/web3.js";
import idlJson from "../../target/idl/stateful_vault.json" with { type: "json" };
import type { StatefulVault } from "../../target/types/stateful_vault.js";
import { buildCloseMessage, buildSpendMessage, clusterTagForGenesis, type MessageDomain, StatefulPqKeypair } from "./pq-signer.js";
import { deriveVaultPdas, type DerivedVaultPdas } from "./simulator.js";
import { guardLeaf, type UsedIndexStore } from "./index-guard.js";

export type ClassicalKindName = "secp256k1" | "ed25519Owner";

/**
 * ============================================================================
 * Solana Devnet / Localnet Anchor TypeScript Client
 * Solana Devnet / Localnet Anchor TypeScript Istemcisi
 * ============================================================================
 *
 * EN:
 * Wraps the Anchor `Program<StatefulVault>` with ergonomic methods for:
 *   - Deriving `VaultState` and `Vault` PDAs
 *   - Initializing a vault with a PQ Merkle root
 *   - Depositing SOL into the vault PDA
 *   - Signing canonical spend messages with the next PQ leaf index and spending
 *   - Recovering the next expected signature index directly from on-chain state
 *   - Closing the vault and reclaiming funds
 *
 * TR:
 * Anchor `Program<StatefulVault>` istemcisini kolay kullanilabilir metotlarla sarar:
 *   - `VaultState` ve `Vault` PDA turetimi
 *   - PQ Merkle koku ile kasa baslatma (`initialize`)
 *   - Kasa PDA'sina SOL yatirma (`deposit`)
 *   - Bir sonraki PQ indeksi ile imzalayip harcama yapma (`spend`)
 *   - Zincir ustu durumdan `current_index` okuyarak kurtarma (`recoverNextIndex`)
 *   - Kasayi kapatma (`close`)
 */

/** Solana packet limit for a serialized transaction. */
export const MAX_TX_BYTES = 1232;
/** Default CU limit for spend (measured worst case is well below; see README). */
export const DEFAULT_SPEND_CU_LIMIT = 400_000; // re-evaluated for wots-v3 below
/**
 * The Anchor TS instruction coder encodes into a fixed 1000-byte buffer, so a
 * single instruction can carry at most 1000 - 8 (discriminator) - args overhead:
 * open: 2 (total_len) + 4 (vec len) -> 986..990; write: 2 (offset) + 4 -> 986.
 * (Both are below the 1232-byte tx limit, which maxChunk also checks.)
 */
export const ANCHOR_ARG_CAP_OPEN = 986;
export const ANCHOR_ARG_CAP_WRITE = 986;
export const SIG_BUFFER_SEED = Buffer.from("sig_buffer", "utf8");

export interface AuthorizedResult {
  txSignature: string;
  usedIndex: number;
  mode: "inline" | "buffer";
  bufferTxs: string[];
  inlineTxBytes: number;
}

export interface OnChainVaultState {
  owner: PublicKey;
  publicKeyRoot: Uint8Array;
  publicSeed: Uint8Array;
  depth: number;
  classicalPublicKey: Uint8Array;
  classicalKind: ClassicalKindName;
  currentIndex: bigint;
  maxSignatures: bigint;
  bump: number;
  vaultBump: number;
}

export class StatefulVaultClient {
  public readonly provider: anchor.AnchorProvider;
  public readonly program: Program<StatefulVault>;

  /** Optional local journal of signed leaves (see index-guard.ts). */
  public usedIndexStore?: UsedIndexStore;

  constructor(provider: anchor.AnchorProvider, programIdOverride?: PublicKey, opts: { usedIndexStore?: UsedIndexStore } = {}) {
    this.provider = provider;
    this.usedIndexStore = opts.usedIndexStore;
    const idl = programIdOverride
      ? { ...idlJson, address: programIdOverride.toBase58() }
      : idlJson;
    this.program = new Program<StatefulVault>(idl as unknown as StatefulVault, provider);
  }

  /**
   * EN: Create a client connected to Solana Devnet (or custom RPC URL).
   * TR: Solana Devnet (veya ozel RPC URL) uzerine baglanan istemci olusturur.
   */
  public static connect(
    rpcUrl: string,
    walletKeypair: Keypair,
    programIdOverride?: PublicKey
  ): StatefulVaultClient {
    const connection = new Connection(rpcUrl, "confirmed");
    const wallet = new anchor.Wallet(walletKeypair);
    const provider = new anchor.AnchorProvider(connection, wallet, {
      commitment: "confirmed",
    });
    return new StatefulVaultClient(provider, programIdOverride);
  }

  public get programId(): PublicKey {
    return this.program.programId;
  }

  public derivePdas(owner: PublicKey): DerivedVaultPdas {
    return deriveVaultPdas(owner, this.programId);
  }

  /**
   * EN: Initialize a new stateful PQ vault on-chain.
   * TR: Zincir ustunde yeni bir durumlu PQ kasasi baslatir.
   */
  public async initialize(
    pqKeypair: StatefulPqKeypair,
    owner: Keypair,
    /** Defaults to 2^depth; the program enforces 2 <= max_signatures <= 2^depth. */
    maxSignatures?: number | bigint,
    opts: {
      /** Classical half: "secp256k1" (default, 65-byte sig) or "ed25519Owner" (owner must sign spends/closes). */
      classicalKind?: ClassicalKindName;
      /** Rent/fee payer (default: the provider wallet). */
      payer?: Keypair;
      /** Testing hook: register this classical key instead of the derived one. */
      classicalPubkeyOverride?: Uint8Array;
    } = {}
  ): Promise<{ txSignature: string; pdas: DerivedVaultPdas }> {
    const pdas = this.derivePdas(owner.publicKey);
    const kind = opts.classicalKind ?? "secp256k1";
    const classicalPubkey =
      opts.classicalPubkeyOverride ?? (kind === "secp256k1" ? pqKeypair.classicalPublicKey : new Uint8Array(64));
    const payer = opts.payer?.publicKey ?? this.provider.wallet.publicKey;
    const signers = opts.payer && !opts.payer.publicKey.equals(owner.publicKey) ? [owner, opts.payer] : [owner];

    const ix = await this.program.methods
      .initialize(
        pqKeypair.rootAsNumberArray(),
        pqKeypair.seedAsNumberArray(),
        pqKeypair.depth,
        new BN((maxSignatures ?? pqKeypair.maxSignatures).toString()),
        kind === "secp256k1" ? { secp256k1: {} } : { ed25519Owner: {} },
        Array.from(classicalPubkey)
      )
      .accountsPartial({
        payer,
        owner: owner.publicKey,
        vaultState: pdas.vaultStatePda,
        vault: pdas.vaultPda,
        systemProgram: SystemProgram.programId,
      })
      .instruction();
    const txSignature = await this.sendIxs([ix], signers);

    return { txSignature, pdas };
  }

  /**
   * EN: Deposit SOL (in lamports) into the vault PDA.
   * TR: Kasa PDA'sina lamport cinsinden SOL yatirir.
   */
  public async deposit(
    vaultStatePda: PublicKey,
    vaultPda: PublicKey,
    amountLamports: bigint | number,
    depositor: Keypair
  ): Promise<string> {
    const ix = await this.program.methods
      .deposit(new BN(amountLamports.toString()))
      .accountsPartial({
        depositor: depositor.publicKey,
        vaultState: vaultStatePda,
        vault: vaultPda,
        systemProgram: SystemProgram.programId,
      })
      .instruction();
    return this.sendIxs([ix], [depositor]);
  }

  /**
   * EN: Sign a spend intent with `pqKeypair` at `index` (defaults to `pqKeypair.nextIndex`)
   *     and execute the on-chain `spend` instruction.
   * TR: Harcama niyetini `pqKeypair` ile `index` konumunda imzalar ve zincirdeki
   *     `spend` talimatini calistirir.
   */
  public async spend(params: {
    vaultStatePda: PublicKey;
    vaultPda: PublicKey;
    destination: PublicKey;
    amountLamports: bigint | number;
    pqKeypair: StatefulPqKeypair;
    payer: Keypair;
    explicitIndex?: number;
    /** Compute-unit limit for the spend tx (max 1_400_000). */
    computeUnitLimit?: number;
    /** "auto" (default): inline if the tx fits in 1232 bytes, else signature buffer. */
    mode?: "auto" | "inline" | "buffer";
    domainOverride?: MessageDomain;
    /** Ed25519Owner vaults: the vault owner keypair (co-signs the final spend/close tx). */
    owner?: Keypair;
    /** Optional per-call journal (overrides the client's usedIndexStore). */
    usedIndexStore?: UsedIndexStore;
    /** TESTING ONLY: skip the client-side one-time-key guard (lets negative tests submit bad indices). */
    unsafeSkipIndexGuard?: boolean;
    classicalSigOverride?: Uint8Array | null;
    classicalMessageOverride?: Uint8Array;
  }): Promise<AuthorizedResult> {
    return this.authorized({ ...params, action: "spend" });
  }

  /**
   * EN: PQ-authorized close: signs a CLOSE message (binds `destination`) with the
   *     current leaf, drains the vault to `destination` and closes VaultState.
   * TR: PQ imzali kapatma: kalan tum SOL `destination` adresine gider.
   */
  public async closeWithPq(params: {
    vaultStatePda: PublicKey;
    vaultPda: PublicKey;
    destination: PublicKey;
    pqKeypair: StatefulPqKeypair;
    payer: Keypair;
    explicitIndex?: number;
    computeUnitLimit?: number;
    mode?: "auto" | "inline" | "buffer";
    domainOverride?: MessageDomain;
    /** Ed25519Owner vaults: the vault owner keypair (co-signs the final spend/close tx). */
    owner?: Keypair;
    /** Optional per-call journal (overrides the client's usedIndexStore). */
    usedIndexStore?: UsedIndexStore;
    /** TESTING ONLY: skip the client-side one-time-key guard (lets negative tests submit bad indices). */
    unsafeSkipIndexGuard?: boolean;
    classicalSigOverride?: Uint8Array | null;
    classicalMessageOverride?: Uint8Array;
  }): Promise<AuthorizedResult> {
    return this.authorized({ ...params, amountLamports: 0, action: "close" });
  }

  private cachedDomain?: MessageDomain;

  /**
   * Message domain for this connection: program id + cluster tag derived from the
   * RPC's genesis hash. Cross-checked against the CLUSTER_TAG constant in the IDL
   * so a client never signs for a cluster the deployed build does not accept.
   */
  public async domain(): Promise<MessageDomain> {
    if (this.cachedDomain) return this.cachedDomain;
    const genesis = await this.provider.connection.getGenesisHash();
    const clusterTag = clusterTagForGenesis(genesis);
    const idlConst = (this.program.idl as any).constants?.find((c: any) => c.name === "CLUSTER_TAG");
    if (idlConst?.value) {
      const idlTag = Buffer.from(JSON.parse(idlConst.value) as number[]);
      if (!idlTag.equals(clusterTag)) {
        throw new Error(`Cluster mismatch: RPC genesis ${genesis} does not match the program build's CLUSTER_TAG (IDL)`);
      }
    }
    this.cachedDomain = { programId: this.programId, clusterTag };
    return this.cachedDomain;
  }

  /** Canonical message the program rebuilds for (action, vault, destination, amount, index). */
  public async buildMessage(action: "spend" | "close", vaultStatePda: PublicKey, destination: PublicKey, amount: bigint | number, index: number, domainOverride?: MessageDomain): Promise<Buffer> {
    const domain = domainOverride ?? (await this.domain());
    return action === "spend"
      ? buildSpendMessage(domain, vaultStatePda, destination, amount, index)
      : buildCloseMessage(domain, vaultStatePda, destination, index);
  }

  private async authorized(params: {
    action: "spend" | "close";
    vaultStatePda: PublicKey;
    vaultPda: PublicKey;
    destination: PublicKey;
    amountLamports: bigint | number;
    pqKeypair: StatefulPqKeypair;
    payer: Keypair;
    explicitIndex?: number;
    computeUnitLimit?: number;
    mode?: "auto" | "inline" | "buffer";
    /** Testing hook: sign under a different domain (e.g. another cluster). */
    domainOverride?: MessageDomain;
    /** Testing hooks for the classical half. */
    /** Ed25519Owner vaults: the vault owner keypair (co-signs the final spend/close tx). */
    owner?: Keypair;
    /** Optional per-call journal (overrides the client's usedIndexStore). */
    usedIndexStore?: UsedIndexStore;
    /** TESTING ONLY: skip the client-side one-time-key guard (lets negative tests submit bad indices). */
    unsafeSkipIndexGuard?: boolean;
    classicalSigOverride?: Uint8Array | null;
    classicalMessageOverride?: Uint8Array;
  }): Promise<AuthorizedResult> {
    const index = params.explicitIndex ?? params.pqKeypair.nextIndex;
    const amount = new BN(params.amountLamports.toString());
    const message = await this.buildMessage(params.action, params.vaultStatePda, params.destination, params.amountLamports, index, params.domainOverride);
    // Fresh on-chain state right before signing (one-time-key guard + classical mode).
    const state = await this.fetchVaultState(params.vaultStatePda);
    if (!Buffer.from(state.publicKeyRoot).equals(params.pqKeypair.publicKeyRoot)) {
      throw new Error("PQ keypair does not match this vault's public_key_root");
    }
    if (!params.unsafeSkipIndexGuard) {
      guardLeaf({
        vault: params.vaultStatePda.toBase58(),
        index,
        onChainIndex: Number(state.currentIndex),
        message,
        store: params.usedIndexStore ?? this.usedIndexStore,
      });
    }
    if (state.classicalKind === "ed25519Owner" && !params.unsafeSkipIndexGuard) {
      if (!params.owner || !params.owner.publicKey.equals(state.owner)) {
        throw new Error("Ed25519Owner vault: pass the vault owner keypair as `owner` (it must co-sign)");
      }
    }
    const signature =
      params.explicitIndex !== undefined
        ? params.pqKeypair.signAtIndex(index, message)
        : params.pqKeypair.signNext(message).signature;
    // Hybrid: Secp256k1 vaults get a secp256k1 signature over the SAME canonical message (or an override,
    // for negative tests); Ed25519Owner vaults get none (the owner's tx signature is the classical half).
    const classicalSig =
      params.classicalSigOverride !== undefined
        ? params.classicalSigOverride
        : state.classicalKind === "secp256k1"
          ? params.pqKeypair.signClassical(params.classicalMessageOverride ?? message)
          : null;
    return this.submitSignature({ ...params, index, amount, signature, classicalSig, owner: params.owner });
  }

  /** Submit an already-produced PQ signature (inline or via the signature buffer). */
  public async submitSignature(params: {
    action: "spend" | "close";
    vaultStatePda: PublicKey;
    vaultPda: PublicKey;
    destination: PublicKey;
    amount: BN;
    index: number;
    signature: Uint8Array;
    /** 65-byte secp256k1 signature (r||s||recovery_id) over the same canonical message; null for Ed25519Owner vaults. */
    classicalSig: Uint8Array | null;
    payer: Keypair;
    /** Ed25519Owner vaults: the owner keypair, added as a required signer. */
    owner?: Keypair;
    /** TESTING: account passed as `owner` (default owner?.publicKey, else omitted). */
    ownerAccount?: PublicKey | null;
    /** TESTING: pass the owner account but mark it as NOT signing. */
    ownerAsNonSigner?: boolean;
    computeUnitLimit?: number;
    mode?: "auto" | "inline" | "buffer";
  }): Promise<AuthorizedResult> {
    const { index, amount, signature } = params;
    const classicalArg = params.classicalSig ? Array.from(params.classicalSig) : null;
    const ownerAccount = params.ownerAccount !== undefined ? params.ownerAccount : (params.owner?.publicKey ?? null);
    const extraSigners = params.owner && !params.ownerAsNonSigner && !params.owner.publicKey.equals(params.payer.publicKey) ? [params.owner] : [];
    const fixOwner = (ix: TransactionInstruction) => {
      if (params.ownerAsNonSigner && ownerAccount) {
        for (const k of ix.keys) if (k.pubkey.equals(ownerAccount)) k.isSigner = false;
      }
      return ix;
    };
    const cuIx = ComputeBudgetProgram.setComputeUnitLimit({
      units: params.computeUnitLimit ?? DEFAULT_SPEND_CU_LIMIT,
    });
    const common = {
      payer: params.payer.publicKey,
      vaultState: params.vaultStatePda,
      vault: params.vaultPda,
      destination: params.destination,
      owner: ownerAccount,
      systemProgram: SystemProgram.programId,
    };

    // Signatures that can never fit a 1232-byte tx (e.g. wots-v3, >= 2178 B) skip
    // the inline attempt (the instruction encoder itself would overflow).
    let inlineIx: TransactionInstruction | null = null;
    let inlineTxBytes = Number.POSITIVE_INFINITY;
    if (signature.length < MAX_TX_BYTES) {
      inlineIx =
        params.action === "spend"
          ? fixOwner(await this.program.methods.spend(amount, new BN(index), Buffer.from(signature), classicalArg).accountsPartial(common).instruction())
          : fixOwner(await this.program.methods.close(new BN(index), Buffer.from(signature), classicalArg).accountsPartial(common).instruction());
      inlineTxBytes = await this.serializedSize([cuIx, inlineIx], params.payer.publicKey);
    }

    const mode = params.mode ?? "auto";
    const useInline = inlineIx !== null && (mode === "inline" || (mode === "auto" && inlineTxBytes <= MAX_TX_BYTES));
    if (useInline && inlineIx) {
      const txSignature = await this.sendIxs([cuIx, inlineIx], [params.payer, ...extraSigners]);
      return { txSignature, usedIndex: index, mode: "inline", bufferTxs: [], inlineTxBytes };
    }

    const sigBufferPda = this.deriveSigBuffer(params.vaultStatePda, params.payer.publicKey);
    const bufferTxs = await this.writeSignatureBuffer(params.vaultStatePda, params.payer, signature);
    const finalIx =
      params.action === "spend"
        ? fixOwner(await this.program.methods.spendFromBuffer(amount, new BN(index), classicalArg).accountsPartial({ ...common, sigBuffer: sigBufferPda }).instruction())
        : fixOwner(await this.program.methods.closeFromBuffer(new BN(index), classicalArg).accountsPartial({ ...common, sigBuffer: sigBufferPda }).instruction());
    const txSignature = await this.sendIxs([cuIx, finalIx], [params.payer, ...extraSigners]);
    return { txSignature, usedIndex: index, mode: "buffer", bufferTxs, inlineTxBytes };
  }

  /**
   * open (closing a stale buffer first, first chunk included) + remaining chunked
   * writes. Chunk sizes are the largest that fit in a 1232-byte tx (measured by
   * serializing real instructions), so a v3 signature needs open + 2 writes.
   */
  public async writeSignatureBuffer(vaultStatePda: PublicKey, payer: Keypair, signature: Uint8Array): Promise<string[]> {
    const sigBufferPda = this.deriveSigBuffer(vaultStatePda, payer.publicKey);
    const txs: string[] = [];
    if (await this.provider.connection.getAccountInfo(sigBufferPda)) {
      txs.push(
        await this.sendIxs([await this.program.methods.closeSigBuffer()
          .accountsPartial({ payer: payer.publicKey, sigBuffer: sigBufferPda }).instruction()], [payer])
      );
    }
    const openAccounts = { payer: payer.publicKey, vaultState: vaultStatePda, sigBuffer: sigBufferPda, systemProgram: SystemProgram.programId };
    const openIx = (n: number) =>
      this.program.methods.openSigBuffer(signature.length, Buffer.from(signature.subarray(0, n))).accountsPartial(openAccounts).instruction();
    const writeIx = (off: number, n: number) =>
      this.program.methods.writeSigBuffer(off, Buffer.from(signature.subarray(off, off + n)))
        .accountsPartial({ payer: payer.publicKey, sigBuffer: sigBufferPda }).instruction();

    const firstLen = await this.maxChunk(Math.min(signature.length, ANCHOR_ARG_CAP_OPEN), (n) => openIx(n), payer.publicKey);
    txs.push(await this.sendIxs([await openIx(firstLen)], [payer]));
    let off = firstLen;
    if (off < signature.length) {
      const writeLen = await this.maxChunk(Math.min(signature.length - off, ANCHOR_ARG_CAP_WRITE), (n) => writeIx(off, n), payer.publicKey);
      for (; off < signature.length; off += writeLen) {
        const n = Math.min(writeLen, signature.length - off);
        txs.push(await this.sendIxs([await writeIx(off, n)], [payer]));
      }
    }
    return txs;
  }

  /** Largest n <= max such that the tx built by mk(n) serializes to <= 1232 bytes. */
  private async maxChunk(max: number, mk: (n: number) => Promise<TransactionInstruction>, feePayer: PublicKey): Promise<number> {
    let lo = 1, hi = max;
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2);
      const size = await this.serializedSize([await mk(mid)], feePayer);
      if (size <= MAX_TX_BYTES) lo = mid; else hi = mid - 1;
    }
    return lo;
  }

  public deriveSigBuffer(vaultStatePda: PublicKey, payer: PublicKey): PublicKey {
    return PublicKey.findProgramAddressSync(
      [SIG_BUFFER_SEED, vaultStatePda.toBuffer(), payer.toBuffer()],
      this.programId
    )[0];
  }

  /** Size in bytes of the legacy tx as it will be sent (provider wallet pays fees). */
  public async serializedSize(ixs: TransactionInstruction[], _signer: PublicKey): Promise<number> {
    const tx = new Transaction().add(...ixs);
    tx.feePayer = this.provider.wallet.publicKey;
    tx.recentBlockhash = "11111111111111111111111111111111";
    const message = tx.compileMessage();
    const msgLen = message.serialize().length;
    const nSigs = message.header.numRequiredSignatures;
    return 1 + 64 * nSigs + msgLen; // compact-u16 sig count + signatures + message
  }

  /**
   * Send with preflight and confirm against the blockhash's lastValidBlockHeight (no fixed
   * 30 s timeout). If the blockhash expires without the tx landing, it can never land, so
   * re-sending with a fresh blockhash is safe (the instruction bytes, and therefore any
   * one-time signature inside them, are identical).
   */
  public async sendIxs(ixs: TransactionInstruction[], signers: Keypair[], maxAttempts = 3): Promise<string> {
    const conn = this.provider.connection;
    const feePayer = this.provider.wallet.publicKey;
    for (let attempt = 1; ; attempt++) {
      const { blockhash, lastValidBlockHeight } = await conn.getLatestBlockhash("confirmed");
      const tx = new Transaction().add(...ixs);
      tx.feePayer = feePayer;
      tx.recentBlockhash = blockhash;
      const others = signers.filter((k, i) => !k.publicKey.equals(feePayer) && signers.findIndex((x) => x.publicKey.equals(k.publicKey)) === i);
      if (others.length) tx.partialSign(...others);
      const signed = await this.provider.wallet.signTransaction(tx);
      const sig = await conn.sendRawTransaction(signed.serialize(), { preflightCommitment: "confirmed" });
      try {
        const res = await conn.confirmTransaction({ signature: sig, blockhash, lastValidBlockHeight }, "confirmed");
        if (res.value.err) throw new Error(`transaction ${sig} failed: ${JSON.stringify(res.value.err)}`);
        return sig;
      } catch (e) {
        if (!(e instanceof TransactionExpiredBlockheightExceededError)) throw e;
        const st = await conn.getSignatureStatus(sig, { searchTransactionHistory: true });
        if (st.value && !st.value.err) return sig;
        if (attempt >= maxAttempts) throw e;
      }
    }
  }

  /**
   * EN: Fetch `VaultState` from Solana.
   * TR: Solana zincirinden `VaultState` hesabini ceker.
   */
  public async fetchVaultState(vaultStatePda: PublicKey): Promise<OnChainVaultState> {
    const raw = await this.program.account.vaultState.fetch(vaultStatePda);
    return {
      owner: raw.owner,
      publicKeyRoot: Uint8Array.from(raw.publicKeyRoot),
      publicSeed: Uint8Array.from(raw.publicSeed),
      depth: raw.depth,
      classicalPublicKey: Uint8Array.from(raw.classicalPubkey),
      classicalKind: ("ed25519Owner" in (raw.classicalKind as object) ? "ed25519Owner" : "secp256k1") as ClassicalKindName,
      currentIndex: BigInt(raw.currentIndex.toString()),
      maxSignatures: BigInt(raw.maxSignatures.toString()),
      bump: raw.bump,
      vaultBump: raw.vaultBump,
    };
  }

  /**
   * EN: Recovery helper — simply fetch `VaultState` and read `current_index`!
   *     Optionally syncs a restored `StatefulPqKeypair` automatically.
   * TR: Kurtarma yardimcisi — sadece `VaultState` hesabini okuyup `current_index`
   *     degerini doner ve istenirse `StatefulPqKeypair` nesnesini esitler!
   */
  public async recoverNextIndex(
    owner: PublicKey,
    pqKeypairToSync?: StatefulPqKeypair
  ): Promise<{ vaultStatePda: PublicKey; currentIndex: bigint; maxSignatures: bigint }> {
    const { vaultStatePda } = this.derivePdas(owner);
    const state = await this.fetchVaultState(vaultStatePda);
    if (pqKeypairToSync) {
      pqKeypairToSync.syncIndexFromChain(state.currentIndex);
    }
    return {
      vaultStatePda,
      currentIndex: state.currentIndex,
      maxSignatures: state.maxSignatures,
    };
  }

  /**
   * EN: Query SOL balance (lamports) held by the `vault` PDA.
   * TR: `vault` PDA'sinin tuttugu SOL bakiyesini (lamport) sorgular.
   */
  public async getVaultBalance(vaultPda: PublicKey): Promise<number> {
    return this.provider.connection.getBalance(vaultPda);
  }

}
