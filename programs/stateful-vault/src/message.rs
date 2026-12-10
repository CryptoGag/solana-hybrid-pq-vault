//! Canonical, domain-separated messages signed by the PQ key.
//! Scheme-independent: every `PqVerifier` signs exactly these bytes.
//!
//! Layout (155 bytes):
//!   "PQVAULT/v2"          10  version string
//!   program_id            32  explicit program binding
//!   cluster_tag           32  genesis hash of the target cluster (compile-time)
//!   action                 1  1 = SPEND, 2 = CLOSE
//!   vault_state           32
//!   destination           32  recipient (spend) / recipient of all funds (close)
//!   amount (u64 LE)        8  0 for CLOSE (= "everything")
//!   index  (u64 LE)        8  one-time leaf index
//!
//! Why the genesis hash: a Solana program cannot read the cluster identity at
//! runtime (there is no genesis-hash sysvar), so the tag is fixed per build via
//! a cargo feature. The genesis hash is the canonical, unforgeable identity of a
//! cluster and the client can fetch it with `getGenesisHash`, so client and
//! program agree without any extra config. Localnet ledgers get a random genesis
//! each run, so localnet builds use the fixed tag sha256("PQVAULT/localnet").

use anchor_lang::prelude::*;

pub const MSG_VERSION: &[u8] = b"PQVAULT/v2";
pub const ACTION_SPEND: u8 = 1;
pub const ACTION_CLOSE: u8 = 2;
pub const MESSAGE_LEN: usize = 10 + 32 + 32 + 1 + 32 + 32 + 8 + 8;

#[cfg(feature = "cluster-devnet")]
pub const CLUSTER_TAG: [u8; 32] = [206, 89, 219, 80, 128, 252, 44, 109, 59, 207, 124, 169, 7, 18, 211, 194, 229, 230, 194, 143, 39, 240, 223, 187, 153, 83, 189, 176, 137, 76, 3, 171]; // EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG
#[cfg(feature = "cluster-mainnet")]
pub const CLUSTER_TAG: [u8; 32] = [69, 41, 105, 152, 166, 248, 226, 167, 132, 219, 93, 159, 149, 225, 143, 194, 63, 112, 68, 26, 16, 57, 68, 104, 1, 8, 152, 121, 176, 140, 126, 240]; // 5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d
#[cfg(feature = "cluster-testnet")]
pub const CLUSTER_TAG: [u8; 32] = [58, 19, 46, 206, 16, 48, 94, 193, 131, 7, 37, 80, 47, 162, 183, 231, 235, 129, 87, 233, 18, 61, 76, 31, 101, 74, 113, 120, 113, 97, 220, 33]; // 4uhcVJyU9pJkvQyS88uRDiswHXSCkY3zQawwpjk2NsNY
#[cfg(feature = "cluster-localnet")]
pub const CLUSTER_TAG: [u8; 32] = [253, 139, 138, 253, 24, 61, 30, 249, 62, 39, 252, 149, 59, 158, 133, 74, 154, 68, 199, 6, 55, 232, 155, 198, 252, 166, 200, 215, 245, 177, 111, 188]; // sha256("PQVAULT/localnet")

#[cfg(not(any(
    feature = "cluster-devnet",
    feature = "cluster-mainnet",
    feature = "cluster-testnet",
    feature = "cluster-localnet"
)))]
compile_error!("Select a cluster feature: cluster-devnet (default), cluster-mainnet, cluster-testnet or cluster-localnet");

#[cfg(any(
    all(feature = "cluster-devnet", any(feature = "cluster-mainnet", feature = "cluster-testnet", feature = "cluster-localnet")),
    all(feature = "cluster-mainnet", any(feature = "cluster-testnet", feature = "cluster-localnet")),
    all(feature = "cluster-testnet", feature = "cluster-localnet")
))]
compile_error!("Select exactly one cluster feature");

pub fn build_message(
    action: u8,
    vault_state: &Pubkey,
    destination: &Pubkey,
    amount: u64,
    index: u64,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(MESSAGE_LEN);
    msg.extend_from_slice(MSG_VERSION);
    msg.extend_from_slice(crate::ID.as_ref());
    msg.extend_from_slice(&CLUSTER_TAG);
    msg.push(action);
    msg.extend_from_slice(vault_state.as_ref());
    msg.extend_from_slice(destination.as_ref());
    msg.extend_from_slice(&amount.to_le_bytes());
    msg.extend_from_slice(&index.to_le_bytes());
    msg
}

pub fn build_spend_message(vault_state: &Pubkey, destination: &Pubkey, amount: u64, index: u64) -> Vec<u8> {
    build_message(ACTION_SPEND, vault_state, destination, amount, index)
}

pub fn build_close_message(vault_state: &Pubkey, destination: &Pubkey, index: u64) -> Vec<u8> {
    build_message(ACTION_CLOSE, vault_state, destination, 0, index)
}
