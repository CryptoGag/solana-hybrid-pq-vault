import { useState } from "react";
import { useSession } from "../session";
import { parseSol } from "../sol";
import { Banner, Btn, Busy, Field, Muted, Screen, Title } from "../ui";

export default function DepositScreen() {
  const session = useSession();
  const [amount, setAmount] = useState("0.05");
  const [localError, setLocalError] = useState<string | null>(null);

  return (
    <Screen>
      <Title>Deposit</Title>
      <Muted>Anyone can deposit. The first deposit must cover the rent-exempt minimum of the empty vault account. SOL stays in the vault until a hybrid spend or close.</Muted>
      <Field label="Amount (SOL)" value={amount} onChangeText={setAmount} placeholder="0.05" />
      {localError ? <Banner tone="danger">{localError}</Banner> : null}
      {session.error ? <Banner tone="danger">{session.error}</Banner> : null}
      {session.busy ? <Busy label={session.busy} /> : null}
      <Btn
        label="Deposit from wallet"
        disabled={!!session.busy}
        onPress={() => {
          try {
            setLocalError(null);
            const lamports = parseSol(amount);
            void session.deposit(lamports);
          } catch (e) {
            setLocalError(e instanceof Error ? e.message : String(e));
          }
        }}
      />
    </Screen>
  );
}
