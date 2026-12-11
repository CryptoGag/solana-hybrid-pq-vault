import { router } from "expo-router";
import { useState } from "react";
import { Pressable, Text, View } from "react-native";
import { useSession } from "../session";
import { Banner, Btn, Busy, Muted, Screen, Title } from "../ui";

const DEPTHS = [2, 3, 4, 5, 6];

export default function CreateScreen() {
  const session = useSession();
  const [depth, setDepth] = useState(4);
  const stored = session.secret;

  return (
    <Screen>
      <Title>Create a vault</Title>
      <Muted>
        The vault owner is the connected Seed Vault key. This phone generates a separate WOTS+ seed and stores it encrypted in the Android Keystore before the create transaction is sent.
      </Muted>
      {stored ? (
        <Banner tone="warn">
          A seed is already saved on this phone (depth {stored.depth}). Creation will reuse it instead of generating a new one, so a failed attempt cannot split the key.
        </Banner>
      ) : (
        <View style={{ flexDirection: "row", flexWrap: "wrap", gap: 8 }}>
          {DEPTHS.map((value) => (
            <Pressable
              key={value}
              onPress={() => setDepth(value)}
              style={{
                paddingVertical: 10,
                paddingHorizontal: 14,
                borderRadius: 10,
                backgroundColor: depth === value ? "#8B7CFF" : "#151B2F",
              }}
            >
              <Text style={{ color: depth === value ? "#0B1020" : "#E8EEF9", fontWeight: "700" }}>
                Depth {value} · {2 ** value - 1} spends
              </Text>
            </Pressable>
          ))}
        </View>
      )}
      <Muted>The last leaf of the tree is reserved for close. A depth-4 vault allows 15 spends.</Muted>
      {session.error ? <Banner tone="danger">{session.error}</Banner> : null}
      {session.busy ? <Busy label={session.busy} /> : null}
      <Btn
        label={stored ? "Retry create" : "Generate seed and create"}
        disabled={!!session.busy || !session.owner}
        onPress={async () => {
          const ok = await session.createVault(depth);
          if (ok) router.push("/backup");
        }}
      />
    </Screen>
  );
}
