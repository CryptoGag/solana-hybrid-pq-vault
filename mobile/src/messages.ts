import { PublicKey } from "@solana/web3.js";
import { concatBytes, u64le, utf8 } from "./bytes";
import { PROGRAM_ID } from "./cluster";

/**
 * Canonical 155-byte message. Layout matches programs/stateful-vault/src/message.rs
 * and app/src/pq-signer.ts `buildVaultMessage`.
 *
 * "PQVAULT/v2" (10) | program id (32) | cluster tag (32) | action (1)
 * | vault state (32) | destination (32) | amount u64 LE (8) | index u64 LE (8)
 */

export const MSG_VERSION = utf8("PQVAULT/v2");
export const ACTION_SPEND = 1;
export const ACTION_CLOSE = 2;
export const MESSAGE_LEN = 155;

export interface MessageDomain {
  programId: PublicKey;
  clusterTag: Uint8Array;
}

export function devnetDomain(): MessageDomain {
  return {
    programId: PROGRAM_ID,
    clusterTag: new PublicKey("EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG").toBytes(),
  };
}

export function buildVaultMessage(
  domain: MessageDomain,
  action: number,
  vaultState: PublicKey,
  destination: PublicKey,
  amountLamports: bigint | number,
  index: bigint | number,
): Uint8Array {
  if (domain.clusterTag.length !== 32) throw new Error("clusterTag must be 32 bytes");
  const msg = concatBytes(
    MSG_VERSION,
    domain.programId.toBytes(),
    domain.clusterTag,
    Uint8Array.of(action),
    vaultState.toBytes(),
    destination.toBytes(),
    u64le(amountLamports),
    u64le(index),
  );
  if (msg.length !== MESSAGE_LEN) throw new Error(`canonical message must be ${MESSAGE_LEN} bytes, got ${msg.length}`);
  return msg;
}

export function buildSpendMessage(
  domain: MessageDomain,
  vaultState: PublicKey,
  destination: PublicKey,
  amountLamports: bigint | number,
  index: bigint | number,
): Uint8Array {
  return buildVaultMessage(domain, ACTION_SPEND, vaultState, destination, amountLamports, index);
}

export function buildCloseMessage(
  domain: MessageDomain,
  vaultState: PublicKey,
  destination: PublicKey,
  index: bigint | number,
): Uint8Array {
  return buildVaultMessage(domain, ACTION_CLOSE, vaultState, destination, 0, index);
}
