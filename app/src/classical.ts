import { createHash } from "node:crypto";
import { secp256k1 } from "@noble/curves/secp256k1";

/**
 * Classical half of the hybrid signature: secp256k1 ECDSA (mirrors programs/stateful-vault/src/classical.rs).
 *
 *  - Signed digest: SHA-256(message) where message is the 155-byte canonical message.
 *  - Signature: 65 bytes = r(32) || s(32) || recovery_id(1), low-s.
 *  - On-chain public key: 64 bytes uncompressed X||Y (no 0x04 prefix).
 *  - Key derivation: the secp256k1 secret key is
 *      sk = SHA-256("PQVAULT_SECP256K1_V1" || classicalSeed || counter_u8)
 *    with counter = 0, 1, ... until sk is a valid scalar (counter 0 succeeds with probability ~1 - 2^-128).
 *    Recommended: classicalSeed is its own random 32-byte seed, independent of the PQ seed
 *    (StatefulPqKeypair.generate default). Legacy single-seed mode passes the PQ master seed here;
 *    the PQ keys use different domain tags (PQVAULT_WOTS3_*), so the keys are still distinct,
 *    but one stolen seed then compromises both halves.
 */
export const CLASSICAL_PUBKEY_LEN = 64;
export const CLASSICAL_SIG_LEN = 65;
const DOMAIN_SECP = Buffer.from("PQVAULT_SECP256K1_V1", "utf8");

export const sha256 = (...parts: Uint8Array[]): Buffer => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return h.digest();
};

export function deriveSecp256k1Secret(classicalSeed: Uint8Array): Buffer {
  for (let counter = 0; counter < 256; counter++) {
    const sk = sha256(DOMAIN_SECP, classicalSeed, Uint8Array.of(counter));
    if (secp256k1.utils.isValidPrivateKey(sk)) return sk;
  }
  throw new Error("unreachable: no valid secp256k1 scalar");
}

export function classicalPublicKey(sk: Uint8Array): Buffer {
  return Buffer.from(secp256k1.getPublicKey(sk, false).subarray(1)); // drop 0x04
}

export function signClassical(sk: Uint8Array, message: Uint8Array): Buffer {
  const sig = secp256k1.sign(sha256(message), sk, { lowS: true });
  return Buffer.concat([Buffer.from(sig.toCompactRawBytes()), Buffer.from([sig.recovery])]);
}

export function verifyClassical(pubkey64: Uint8Array, message: Uint8Array, sig65: Uint8Array): boolean {
  if (sig65.length !== CLASSICAL_SIG_LEN || pubkey64.length !== CLASSICAL_PUBKEY_LEN || sig65[64] > 1) return false;
  try {
    const sig = secp256k1.Signature.fromCompact(Buffer.from(sig65.subarray(0, 64))).addRecoveryBit(sig65[64]);
    if (sig.hasHighS()) return false; // the Solana syscall rejects malleable signatures
    const recovered = sig.recoverPublicKey(sha256(message)).toRawBytes(false).subarray(1);
    return Buffer.from(recovered).equals(Buffer.from(pubkey64));
  } catch {
    return false;
  }
}
