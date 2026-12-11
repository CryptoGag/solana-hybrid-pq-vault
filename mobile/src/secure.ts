import * as SecureStore from "expo-secure-store";
import { fromHex } from "./bytes";
import type { DurableJournalStore, LeafJournal } from "./indexGuard";

/**
 * Android Keystore-backed storage via expo-secure-store.
 * On Android the value is encrypted with a key that lives in AndroidKeyStore
 * (see expo-secure-store AESEncryptor). The WOTS+ seed and the leaf journal
 * are both stored here. Neither is hardcoded.
 */

const JOURNAL_KEY = "pqvault.journal";
const SECRET_KEY = "pqvault.secrets";

export interface StoredSecret {
  seedHex: string;
  depth: number;
}

type SecretMap = Record<string, StoredSecret>;

async function readJson<T>(key: string): Promise<T | null> {
  const raw = await SecureStore.getItemAsync(key);
  if (!raw) return null;
  return JSON.parse(raw) as T;
}

export function secureJournalStore(): DurableJournalStore {
  return {
    async load(vault: string): Promise<LeafJournal | null> {
      const all = await readJson<Record<string, LeafJournal>>(JOURNAL_KEY);
      return all?.[vault] ?? null;
    },
    async save(vault: string, journal: LeafJournal): Promise<void> {
      const all = (await readJson<Record<string, LeafJournal>>(JOURNAL_KEY)) ?? {};
      all[vault] = journal;
      // setItemAsync resolves after the encrypted write is committed.
      await SecureStore.setItemAsync(JOURNAL_KEY, JSON.stringify(all));
    },
  };
}

export async function loadSecret(owner: string): Promise<StoredSecret | null> {
  const all = await readJson<SecretMap>(SECRET_KEY);
  const hit = all?.[owner];
  if (!hit) return null;
  if (fromHex(hit.seedHex).length !== 32) return null;
  if (!Number.isInteger(hit.depth) || hit.depth < 1 || hit.depth > 14) return null;
  return hit;
}

export async function saveSecret(owner: string, secret: StoredSecret): Promise<void> {
  const all = (await readJson<SecretMap>(SECRET_KEY)) ?? {};
  all[owner] = secret;
  await SecureStore.setItemAsync(SECRET_KEY, JSON.stringify(all));
}
