import { router, useFocusEffect } from "expo-router";
import { useCallback } from "react";
import { Text, View } from "react-native";
import { remainingSpends } from "../program";
import { useSession } from "../session";
import { formatSol } from "../sol";
import { Banner, Btn, Busy, Card, Muted, Screen, Title } from "../ui";

export default function HomeScreen() {
  const session = useSession();
  const refresh = session.refresh;
  useFocusEffect(
    useCallback(() => {
      refresh().catch(() => undefined);
    }, [refresh]),
  );

  const state = session.snapshot?.state;
  const remaining = state ? remainingSpends(state.currentIndex, state.maxSignatures) : 0n;

  return (
    <Screen>
      <Title>Hybrid post-quantum vault</Title>
      <Muted>Devnet only. Ed25519 owner signatures stay in the Seed Vault. WOTS+ one-time keys are created on this phone.</Muted>
      {session.genesisOk === false ? <Banner tone="danger">This phone is not talking to Devnet. Sending is disabled.</Banner> : null}
      <Banner tone="warn">
        Each WOTS+ leaf can sign one message. Back up the seed, and do not restore an old copy onto a second device that might still sign.
      </Banner>
      {session.error ? <Banner tone="danger">{session.error}</Banner> : null}
      {session.busy ? <Busy label={session.busy} /> : null}

      {!session.owner ? (
        <Btn label="Connect wallet" onPress={() => session.connect()} disabled={!!session.busy || session.genesisOk === false} />
      ) : (
        <Card>
          <Muted>Owner</Muted>
          <Text selectable style={{ color: "#E8EEF9" }}>{session.owner.toBase58()}</Text>
          <Muted>Cluster: Devnet</Muted>
        </Card>
      )}

      {session.owner && !state ? (
        <Card>
          <Muted>No vault for this wallet yet.</Muted>
          <Btn label="Create vault" onPress={() => router.push("/create")} disabled={!!session.busy} />
        </Card>
      ) : null}

      {state ? (
        <Card>
          <Muted>Vault balance</Muted>
          <Text style={{ color: "#E8EEF9", fontSize: 28, fontWeight: "700" }}>{formatSol(session.snapshot?.balanceLamports ?? 0)} SOL</Text>
          <Muted>On-chain leaf {state.currentIndex.toString()} of {state.maxSignatures.toString()}</Muted>
          <Muted>Local next leaf {session.localNext ?? 0}</Muted>
          <Muted>Remaining spends {remaining.toString()} (last leaf is reserved for close)</Muted>
          <Muted>Tree depth {state.depth} · {state.classicalKind}</Muted>
          <View style={{ gap: 10, marginTop: 8 }}>
            <Btn label="Deposit" onPress={() => router.push("/deposit")} disabled={!!session.busy} />
            <Btn label="Spend" onPress={() => router.push("/spend")} disabled={!!session.busy || remaining === 0n} />
            <Btn label="Close vault" onPress={() => router.push("/close")} disabled={!!session.busy} tone="danger" />
            <Btn label="Seed backup" onPress={() => router.push("/backup")} tone="ghost" />
          </View>
        </Card>
      ) : null}

      {session.guardCode === "behind" ? (
        <Card>
          <Banner tone="warn">
            The index stored on this phone is behind the vault. That happens when an old backup is restored. Sync only if this phone never signed the current leaf and no other device has a signature in flight.
          </Banner>
          <Btn label="Sync local index to the chain" onPress={() => session.acknowledge()} disabled={!!session.busy} tone="danger" />
        </Card>
      ) : null}

      {session.owner ? (
        <Card>
          <Muted>Recent transactions</Muted>
          {session.log.length === 0 ? <Muted>None yet.</Muted> : session.log.map((line, i) => (
            <Text key={`${i}-${line}`} selectable style={{ color: "#C9D4EA", fontSize: 12 }}>{line}</Text>
          ))}
        </Card>
      ) : null}
    </Screen>
  );
}
