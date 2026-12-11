# Hybrid PQ Vault for Android (Solana Seeker)

Expo app that talks to the immutable Devnet program `GaKVZ4SNZTMFq9VZoucn925aHCe6mVrT4PQjHK1AoP1b`. It supports only `Ed25519Owner` vaults. The owner key is used through Solana Mobile Wallet Adapter and never enters the app. The WOTS+ seed is generated on the device and stored with `expo-secure-store`, whose Android implementation encrypts values with a key held in the Android Keystore.

The app hardcodes `https://api.devnet.solana.com` and will not sign or send a transaction unless `getGenesisHash()` returns `EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG`.

Screens: connect, create vault, deposit, spend (WOTS+ plus the Ed25519 owner), status with remaining spends, close, and seed backup. A spend or close uploads the WOTS+ signature through the program's signature buffer (open, one or two writes, then `spend_from_buffer` / `close_from_buffer`) because the signature is larger than a Solana transaction. The wallet asks for approval on each of those transactions.

## Install the debug APK on a Seeker

The debug APK is `android/app/build/outputs/apk/debug/app-debug.apk` after the build below. It is signed with the Android debug keystore.

1. On the Seeker, open Settings → System → Developer options and turn on USB debugging. A Seeker installs sideloaded apps the same way as any other Android phone.
2. Connect the phone and run:

   ```bash
   adb install -r app-debug.apk
   ```

3. If Play Protect warns about the debug signature, allow this install.
4. Open **Hybrid PQ Vault**, connect the Seed Vault wallet, and stay on Devnet. Fund the wallet with Devnet SOL before creating a vault (the wallet pays fees, vault rent, and the temporary signature-buffer rent).

This build is not a Play Store release. Do not install it for mainnet funds.

## Back up the seed safely

Creating a vault draws 32 random bytes and writes them to the Keystore **before** the initialize transaction is sent. The Seed Vault key is a different key and stays in the wallet.

1. After create, open **Seed backup**.
2. Reveal the seed and write the hex on paper.
3. Keep the paper offline. Do not photograph it into a gallery that syncs to the cloud, and do not store it beside a copy of another phone's leaf journal.
4. The Keystore copy is what this phone uses day to day. It is encrypted, and it is not a backup: wiping the phone or uninstalling the app deletes it.

A new phone can spend an existing vault only with that seed. The app also keeps a journal of the next leaf index. If the journal is missing and the vault's on-chain index has moved, the app refuses to sign. You can explicitly sync the local index up to the chain, and you should do that only when you know this phone never signed the current leaf and no other device has a signature that might still land.

## Risks of stateful one-time keys

WOTS+ leaves are one-time. Signing two different messages with the same leaf leaks enough of the hash chains for that leaf to be forged. The program will not accept the same index twice, but it cannot see a signature that never landed.

What the app does about that:

- It saves the next leaf index and the SHA-256 of the exact message, and waits for that write, before it produces a WOTS+ signature.
- It allows a retry only when the message is identical. Changing the amount, destination, or action is refused, and the leaf is burned for anything else.
- Before every signature it reads `VaultState.current_index`. If the local index is behind the chain, it refuses. That is the restored-backup case.
- The last leaf of the tree is used only for close. Earlier leaves can close too; closing is allowed at the current index and burns that leaf.

Use one phone for a vault. Two devices with the same seed and separate journals can each sign the current leaf. This cryptography is experimental and unaudited. Devnet only.

## Develop

```bash
cd mobile
npm install
npm test          # WOTS+ byte match, Merkle paths, index guard, Anchor instruction bytes
npm run typecheck
npm run devnet    # create, deposit, spend, close on Devnet with the same modules
```

`npm run devnet` uses an in-memory Ed25519 keypair as a stand-in for Mobile Wallet Adapter and writes public transaction signatures to `devnet-e2e-results.json`. It does not write the seed or the keypair. The public Devnet RPC no longer serves `requestAirdrop` (HTTP 410), and faucet.solana.com requires a GitHub login, so the script funds the owner through another Devnet endpoint that still airdrops, then confirms that signature and sends every vault transaction on `https://api.devnet.solana.com` after the genesis check.

An Android emulator with the Solana Mobile fake wallet was not available here (no `/dev/kvm`), so the end-to-end Devnet run is the Node script above. The phone build sends those same transactions through `transact` / `signAndSendTransactions`.

The debug APK built for a Seeker is arm64-v8a.

### Debug APK

Requires a JDK, the Android SDK, and an NDK that Expo's prebuild selects.

```bash
cd mobile
npx expo prebuild --platform android --no-install
cd android
./gradlew assembleDebug
```

The APK is `android/app/build/outputs/apk/debug/app-debug.apk`. `android/` is generated and gitignored.
