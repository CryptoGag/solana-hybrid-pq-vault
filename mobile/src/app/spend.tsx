import { useState } from "react";
import { useSession } from "../session";
import { formatSol, parseSol } from "../sol";
import { Banner, Btn, Busy, Field, Muted, Screen, Title } from "../ui";

export default function SpendScreen() {
  const session = useSession();
  const state = session.snapshot?.state;
  const pending = session.pending;
  const locked = !!pending && !!state && pending.index === Number(state.currentIndex) && pending.action === "spend";
  const [destination, setDestination] = useState(locked ? pending.destination : "");
  const [amount, setAmount] = useState(locked ? formatSol(BigInt(pending.amountLamports)) : "0.01");
  const [localError, setLocalError] = useState<string | null>(null);

  return (
    <Screen>
      <Title>Spend</Title>
      <Muted>
        The phone signs with the next WOTS+ leaf, then the wallet co-signs as the Ed25519 owner. The signature is uploaded in a few transactions because it is larger than a Solana packet. The wallet asks you to approve each one.
      </Muted>
      {locked ? (
        <Banner tone="warn">
          Leaf {pending.index} is already reserved for {formatSol(BigInt(pending.amountLamports))} SOL to {pending.destination}. Retry that exact spend. A different amount or destination would reuse the one-time key.
        </Banner>
      ) : (
        <Muted>Leave the destination empty to send to this wallet. The last leaf cannot be used for a spend.</Muted>
      )}
      <Field
        label="Destination"
        value={locked ? pending.destination : destination}
        onChangeText={setDestination}
        placeholder="wallet address, or empty for this wallet"
        editable={!locked}
      />
      <Field
        label="Amount (SOL)"
        value={locked ? formatSol(BigInt(pending.amountLamports)) : amount}
        onChangeText={setAmount}
        editable={!locked}
      />
      {localError ? <Banner tone="danger">{localError}</Banner> : null}
      {session.error ? <Banner tone="danger">{session.error}</Banner> : null}
      {session.busy ? <Busy label={session.busy} /> : null}
      <Btn
        label={locked ? "Retry this spend" : "Sign and spend"}
        disabled={!!session.busy}
        onPress={() => {
          try {
            setLocalError(null);
            const dest = locked ? pending.destination : destination;
            const lamports = locked ? BigInt(pending.amountLamports) : parseSol(amount);
            void session.spend(dest, lamports);
          } catch (e) {
            setLocalError(e instanceof Error ? e.message : String(e));
          }
        }}
      />
    </Screen>
  );
}
