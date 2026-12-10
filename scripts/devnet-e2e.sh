#!/usr/bin/env bash
# Deploy/upgrade on Devnet and run the full on-chain flow (both classical modes).
# Needs ~0.8 SOL Devnet in ~/.config/solana/id.json (the program buffer is refunded after the upgrade).
# Every command targets Devnet explicitly; the global solana config is not touched.
set -euo pipefail
source ~/.cargo/env
export PATH=$HOME/.local/share/solana/install/active_release/bin:$HOME/.avm/bin:$PATH
cd "$(dirname "$0")/.."
DEVNET_URL=https://api.devnet.solana.com
DEVNET_GENESIS=EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG
TAG=${TAG:-v6}
check_devnet() { [ "$(solana genesis-hash -u "$DEVNET_URL")" = "$DEVNET_GENESIS" ] || { echo "NOT DEVNET, aborting"; exit 1; }; }
echo "Wallet: $(solana address)  Balance: $(solana balance -u "$DEVNET_URL")"
check_devnet
if [ "${SKIP_DEPLOY:-0}" != 1 ]; then
  anchor build   # default features: wots-v3 + cluster-devnet
  check_devnet
  anchor deploy --provider.cluster devnet 2>&1 | tee "deploy-devnet-$TAG.log"
fi
check_devnet
cd app
ANCHOR_PROVIDER_URL=$DEVNET_URL ANCHOR_WALLET=$HOME/.config/solana/id.json \
  RESULTS_FILE=../test-results-devnet-$TAG.json npx tsx --test tests/stateful-vault.anchor.ts 2>&1 | tee "../e2e-devnet-$TAG.log"
