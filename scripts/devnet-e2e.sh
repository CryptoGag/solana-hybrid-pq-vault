#!/usr/bin/env bash
# Deploy to Devnet and run the full on-chain flow. Needs ~2 SOL in ~/.config/solana/id.json.
set -euo pipefail
source ~/.cargo/env
export PATH=$HOME/.local/share/solana/install/active_release/bin:$HOME/.avm/bin:$PATH
cd "$(dirname "$0")/.."
# global config not touched; all commands below pass --url devnet
echo "Wallet: $(solana address)  Balance: $(solana balance -u devnet)"; [ "$(solana genesis-hash -u devnet)" = EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG ] || { echo NOT DEVNET; exit 1; }
anchor build
anchor deploy --provider.cluster devnet 2>&1 | tee deploy-devnet.log
cd app
ANCHOR_PROVIDER_URL=https://api.devnet.solana.com ANCHOR_WALLET=$HOME/.config/solana/id.json \
  RESULTS_FILE=../test-results-devnet.json npx tsx --test tests/stateful-vault.anchor.ts
