import { useState } from "react";
import { useSession } from "../session";
import { Banner, Btn, Busy, Field, Muted, Screen, Title } from "../ui";

export default function CloseScreen() {
  const session = useSession();
  const state = session.snapshot?.state;
  const pending = session.pending;
  const leafReservedForSpend = !!pending && !!state && pending.index === Number(state.currentIndex) && pending.action === "spend";
  const lockedClose = !!pending && !!state && pending.index === Number(state.currentIndex) && pending.action === "close";
  const [destination, setDestination] = useState("");

  return (
    <Screen>
      <Title>Close</Title>
      <Muted>
        Close spends the current one-time leaf on a close message, drains the vault, and returns the vault account rent to the destination. The last leaf can only be used for this.
      </Muted>
      {leafReservedForSpend ? (
        <Banner tone="danger">
          The current leaf is reserved for a spend. Retry that spend first. Closing with a different message would leak the one-time key.
        </Banner>
      ) : null}
      {lockedClose ? (
        <Banner tone="warn">This leaf is reserved for a close to {pending.destination}. Retry that exact close.</Banner>
      ) : (
        <Muted>Leave the destination empty to return the SOL to this wallet.</Muted>
      )}
      <Field
        label="Destination"
        value={lockedClose ? pending.destination : destination}
        onChangeText={setDestination}
        placeholder="wallet address, or empty for this wallet"
        editable={!lockedClose}
      />
      {session.error ? <Banner tone="danger">{session.error}</Banner> : null}
      {session.busy ? <Busy label={session.busy} /> : null}
      <Btn
        label={lockedClose ? "Retry close" : "Sign and close"}
        tone="danger"
        disabled={!!session.busy || leafReservedForSpend}
        onPress={() => {
          const dest = lockedClose ? pending.destination : destination;
          void session.closeVault(dest);
        }}
      />
    </Screen>
  );
}
