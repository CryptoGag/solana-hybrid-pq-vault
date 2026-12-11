import { createContext, ReactNode, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import { Connection, PublicKey } from "@solana/web3.js";
import { fromHex, toHex } from "./bytes";
import { assertDevnetGenesis, DEVNET_RPC } from "./cluster";
import { acknowledgeOnChainIndex, journalId, OneTimeKeyGuardError, type PendingIntent } from "./indexGuard";
import { connectWallet, mwaSender } from "./mwa";
import { deriveVault } from "./program";
import { loadSecret, saveSecret, secureJournalStore, type StoredSecret } from "./secure";
import { MobileVaultClient, type TxSender, type VaultSnapshot } from "./vaultClient";
import { WotsKeypair } from "./wots";

interface SessionValue {
  genesisOk: boolean | null;
  owner: PublicKey | null;
  busy: string | null;
  error: string | null;
  guardCode: string | null;
  log: string[];
  snapshot: VaultSnapshot | null;
  secret: StoredSecret | null;
  keypair: WotsKeypair | null;
  localNext: number | null;
  pending: PendingIntent | null;
  connect: () => Promise<void>;
  refresh: () => Promise<void>;
  createVault: (depth: number) => Promise<boolean>;
  deposit: (lamports: bigint) => Promise<void>;
  spend: (destination: string, lamports: bigint) => Promise<void>;
  closeVault: (destination: string) => Promise<void>;
  acknowledge: () => Promise<void>;
}

const SessionContext = createContext<SessionValue | null>(null);

function explain(error: unknown): { message: string; code: string | null } {
  if (error instanceof OneTimeKeyGuardError) return { message: error.message, code: error.code };
  if (error instanceof Error) return { message: error.message, code: null };
  return { message: String(error), code: null };
}

export function SessionProvider({ children }: { children: ReactNode }) {
  const connection = useMemo(() => new Connection(DEVNET_RPC, "confirmed"), []);
  const journal = useMemo(() => secureJournalStore(), []);
  const senderRef = useRef<TxSender | null>(null);
  const clientRef = useRef<MobileVaultClient | null>(null);
  const lockRef = useRef<Promise<unknown>>(Promise.resolve());

  const [genesisOk, setGenesisOk] = useState<boolean | null>(null);
  const [owner, setOwner] = useState<PublicKey | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [guardCode, setGuardCode] = useState<string | null>(null);
  const [log, setLog] = useState<string[]>([]);
  const [snapshot, setSnapshot] = useState<VaultSnapshot | null>(null);
  const [secret, setSecret] = useState<StoredSecret | null>(null);
  const [keypair, setKeypair] = useState<WotsKeypair | null>(null);
  const [localNext, setLocalNext] = useState<number | null>(null);
  const [pending, setPending] = useState<PendingIntent | null>(null);

  const note = useCallback((line: string) => {
    setLog((prev) => [line, ...prev].slice(0, 20));
  }, []);

  const exclusive = useCallback(<T,>(fn: () => Promise<T>): Promise<T> => {
    const run = lockRef.current.then(fn, fn);
    lockRef.current = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }, []);

  const loadLocal = useCallback(
    async (ownerKey: PublicKey) => {
      const stored = await loadSecret(ownerKey.toBase58());
      setSecret(stored);
      if (!stored) {
        setKeypair(null);
        setLocalNext(null);
        setPending(null);
        return null;
      }
      const kp = WotsKeypair.fromSeed(fromHex(stored.seedHex), stored.depth);
      setKeypair(kp);
      const id = journalId(deriveVault(ownerKey).vaultState.toBase58(), toHex(kp.publicKeyRoot));
      const entry = await journal.load(id);
      setLocalNext(entry?.nextIndex ?? 0);
      setPending(entry?.pending ?? null);
      return kp;
    },
    [journal],
  );

  const refresh = useCallback(async () => {
    const client = clientRef.current;
    if (!client) return;
    const snap = await client.snapshot();
    setSnapshot(snap);
    await loadLocal(client.sender.publicKey);
  }, [loadLocal]);

  useEffect(() => {
    let cancelled = false;
    connection
      .getGenesisHash()
      .then((hash) => {
        if (cancelled) return;
        try {
          assertDevnetGenesis(hash);
          setGenesisOk(true);
        } catch (e) {
          setGenesisOk(false);
          setError(explain(e).message);
        }
      })
      .catch((e) => {
        if (!cancelled) setError(explain(e).message);
      });
    return () => {
      cancelled = true;
    };
  }, [connection]);

  const connect = useCallback(async () => {
    setBusy("Waiting for the wallet…");
    setError(null);
    setGuardCode(null);
    try {
      assertDevnetGenesis(await connection.getGenesisHash());
      const auth = await connectWallet();
      const sender = mwaSender(connection, auth.publicKey, auth.authToken);
      senderRef.current = sender;
      clientRef.current = new MobileVaultClient(connection, sender, journal);
      setOwner(auth.publicKey);
      await loadLocal(auth.publicKey);
      setSnapshot(await clientRef.current.snapshot());
      note(`Connected ${auth.publicKey.toBase58()}`);
    } catch (e) {
      const explained = explain(e);
      setError(explained.message);
      setGuardCode(explained.code);
    } finally {
      setBusy(null);
    }
  }, [connection, journal, loadLocal, note]);

  const run = useCallback(
    async (label: string, fn: (client: MobileVaultClient) => Promise<void>): Promise<boolean> => {
      const client = clientRef.current;
      if (!client) {
        setError("Connect the wallet first.");
        return false;
      }
      setBusy(label);
      setError(null);
      setGuardCode(null);
      try {
        await exclusive(() => fn(client));
        await refresh();
        return true;
      } catch (e) {
        const explained = explain(e);
        setError(explained.message);
        setGuardCode(explained.code);
        await refresh().catch(() => undefined);
        return false;
      } finally {
        setBusy(null);
      }
    },
    [exclusive, refresh],
  );

  const createVault = useCallback(
    async (depth: number): Promise<boolean> => {
      return run("Creating the vault…", async (client) => {
        const ownerKey = client.sender.publicKey;
        const snap = await client.snapshot();
        if (snap.state) throw new Error("this wallet already has a vault");
        let stored = await loadSecret(ownerKey.toBase58());
        if (!stored) {
          const seed = new Uint8Array(32);
          crypto.getRandomValues(seed);
          stored = { seedHex: toHex(seed), depth };
          await saveSecret(ownerKey.toBase58(), stored);
        }
        const kp = WotsKeypair.fromSeed(fromHex(stored.seedHex), stored.depth);
        setSecret(stored);
        setKeypair(kp);
        const { txSignature } = await client.initialize(kp);
        note(`initialize ${txSignature}`);
      });
    },
    [note, run],
  );

  const deposit = useCallback(
    async (lamports: bigint) => {
      await run("Depositing…", async (client) => {
        const sig = await client.deposit(lamports);
        note(`deposit ${sig}`);
      });
    },
    [note, run],
  );

  const spend = useCallback(
    async (destination: string, lamports: bigint) => {
      await run("Spending (wallet will ask for each transaction)…", async (client) => {
        const kp = keypair ?? (await loadLocal(client.sender.publicKey));
        if (!kp) throw new Error("no post-quantum seed is stored for this wallet");
        const dest = destination.trim() ? new PublicKey(destination.trim()) : client.sender.publicKey;
        const result = await client.spend(kp, dest, lamports);
        note(`spend leaf ${result.usedIndex} ${result.txSignature}`);
        for (const sig of result.bufferTxs) note(`buffer ${sig}`);
      });
    },
    [keypair, loadLocal, note, run],
  );

  const closeVault = useCallback(
    async (destination: string) => {
      await run("Closing (wallet will ask for each transaction)…", async (client) => {
        const kp = keypair ?? (await loadLocal(client.sender.publicKey));
        if (!kp) throw new Error("no post-quantum seed is stored for this wallet");
        const dest = destination.trim() ? new PublicKey(destination.trim()) : client.sender.publicKey;
        const result = await client.close(kp, dest);
        note(`close leaf ${result.usedIndex} ${result.txSignature}`);
        for (const sig of result.bufferTxs) note(`buffer ${sig}`);
      });
    },
    [keypair, loadLocal, note, run],
  );

  const acknowledge = useCallback(async () => {
    await run("Recording the on-chain index…", async (client) => {
      const snap = await client.snapshot();
      if (!snap.state) throw new Error("no vault to sync");
      const kp = keypair ?? (await loadLocal(client.sender.publicKey));
      if (!kp) throw new Error("no post-quantum seed is stored for this wallet");
      await acknowledgeOnChainIndex({
        vault: journalId(snap.pdas.vaultState.toBase58(), toHex(kp.publicKeyRoot)),
        onChainIndex: Number(snap.state.currentIndex),
        store: journal,
      });
      note(`local index set to on-chain ${snap.state.currentIndex.toString()}`);
    });
  }, [journal, keypair, loadLocal, note, run]);

  const value: SessionValue = {
    genesisOk,
    owner,
    busy,
    error,
    guardCode,
    log,
    snapshot,
    secret,
    keypair,
    localNext,
    pending,
    connect,
    refresh,
    createVault,
    deposit,
    spend,
    closeVault,
    acknowledge,
  };

  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

export function useSession(): SessionValue {
  const value = useContext(SessionContext);
  if (!value) throw new Error("useSession must be used inside SessionProvider");
  return value;
}
