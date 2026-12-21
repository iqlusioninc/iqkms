//! Ethereum addresses, digests, and signatures shared by the client and server.
//!
//! The keyring indexes the 20 address bytes. Chain IDs select the transaction
//! signing domain and can affect checksum formatting, but the same public key
//! always derives the same address.

pub use alloy_primitives::{Address, B256, Signature};

/// Chain ID used by the [EIP-155] RPC.
///
/// [EIP-155]: https://eips.ethereum.org/EIPS/eip-155
pub type ChainId = u64;
