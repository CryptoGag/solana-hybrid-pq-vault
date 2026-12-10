#!/usr/bin/env bash
# Local validator tests need the localnet cluster tag build; rebuild the devnet artifact afterwards.
set -euo pipefail
source ~/.cargo/env
export PATH=$HOME/.local/share/solana/install/active_release/bin:$HOME/.avm/bin:$PATH
cd "$(dirname "$0")/.."
anchor build -- --no-default-features --features wots-v3,cluster-localnet
anchor test --provider.cluster localnet --validator legacy --skip-build
(cd app && npx tsx --test tests/stateful-vault.spec.ts)
anchor build   # default features: wots-v3 + cluster-devnet (matches the Devnet deployment)
