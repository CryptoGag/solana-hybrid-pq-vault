const LAMPORTS = 1_000_000_000n;

export function parseSol(input: string): bigint {
  const s = input.trim();
  if (!/^\d+(\.\d{0,9})?$/.test(s)) {
    throw new Error("enter a SOL amount with at most 9 decimal places");
  }
  const [whole, frac = ""] = s.split(".");
  const padded = (frac + "000000000").slice(0, 9);
  return BigInt(whole) * LAMPORTS + BigInt(padded);
}

export function formatSol(lamports: bigint | number): string {
  const value = BigInt(lamports);
  const negative = value < 0n;
  const abs = negative ? -value : value;
  const whole = abs / LAMPORTS;
  const frac = (abs % LAMPORTS).toString().padStart(9, "0").replace(/0+$/, "");
  return `${negative ? "-" : ""}${whole.toString()}${frac ? `.${frac}` : ""}`;
}

export function shortKey(value: string): string {
  if (value.length <= 12) return value;
  return `${value.slice(0, 4)}…${value.slice(-4)}`;
}
