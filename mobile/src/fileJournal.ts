import fs from "node:fs";
import path from "node:path";
import type { DurableJournalStore, LeafJournal } from "./indexGuard";

/**
 * JSON journal on disk. The temp file is fsynced before it is renamed over the
 * real file, so a crash cannot leave a half-written next index.
 * Used by the Node Devnet runner. The phone uses the Keystore-backed store.
 */
export class FileJournalStore implements DurableJournalStore {
  private data: Record<string, LeafJournal>;

  constructor(readonly file: string) {
    this.data = fs.existsSync(file) ? (JSON.parse(fs.readFileSync(file, "utf8")) as Record<string, LeafJournal>) : {};
  }

  async load(vault: string): Promise<LeafJournal | null> {
    const hit = this.data[vault];
    return hit ? structuredClone(hit) : null;
  }

  async save(vault: string, journal: LeafJournal): Promise<void> {
    this.data[vault] = structuredClone(journal);
    const dir = path.dirname(this.file);
    fs.mkdirSync(dir, { recursive: true });
    const tmp = this.file + ".tmp";
    const fd = fs.openSync(tmp, "w", 0o600);
    try {
      fs.writeSync(fd, JSON.stringify(this.data));
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmp, this.file);
  }
}
