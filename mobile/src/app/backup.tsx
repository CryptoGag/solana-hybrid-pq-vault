import { useState } from "react";
import { Text } from "react-native";
import { useSession } from "../session";
import { Banner, Btn, Card, Muted, Screen, Title } from "../ui";

function grouped(hex: string): string {
  return hex.replace(/(.{8})/g, "$1 ").trim();
}

export default function BackupScreen() {
  const session = useSession();
  const [revealed, setRevealed] = useState(false);
  const [checked, setChecked] = useState(false);

  return (
    <Screen>
      <Title>Back up the seed</Title>
      <Muted>
        The WOTS+ seed is 32 random bytes. The app keeps a copy encrypted with the Android Keystore, so the wallet key and the seed never share a store. The Keystore copy dies with the phone. The paper copy is how you move to a new device.
      </Muted>
      <Banner tone="warn">
        Write the seed down offline. Do not screenshot it into a cloud backup, and do not keep it in the same place as an old leaf journal from another phone. One signer per vault.
      </Banner>
      <Card>
        <Muted>Depth {session.secret?.depth ?? "—"}</Muted>
        {revealed && session.secret ? (
          <Text selectable style={{ color: "#E8EEF9", fontSize: 16, letterSpacing: 0.5 }}>{grouped(session.secret.seedHex)}</Text>
        ) : (
          <Muted>Hidden until you choose to reveal it.</Muted>
        )}
      </Card>
      <Btn label={revealed ? "Hide seed" : "Reveal seed"} onPress={() => setRevealed((v) => !v)} tone="ghost" />
      <Btn
        label={checked ? "I wrote the seed down" : "Tap after the seed is written down"}
        onPress={() => setChecked(true)}
        tone={checked ? "accent" : "ghost"}
      />
      {checked ? <Banner tone="ok">Keep that copy offline. The app will keep using the Keystore copy on this phone.</Banner> : null}
      <Muted>
        Stateful-key risks: signing two different messages with one leaf lets an attacker forge that leaf. A crashed or retried transaction is safe only when the message is identical, which is why the next leaf index is saved before the signature. Restoring an older copy of this phone is refused when its index is behind the chain. The chain never accepts a leaf twice, but it cannot see a signature that never landed.
      </Muted>
    </Screen>
  );
}
