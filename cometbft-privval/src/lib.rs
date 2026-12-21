//! CometBFT v0.38 remote validator messages, canonical sign bytes, and Ed25519 signatures.
//!
//! A [`Validator`] binds requests to one chain and one consensus key. It prepares
//! messages without touching a private key. Both synchronous and async callers
//! can check their signing state before dispatching work to a provider.
//!
//! **Stateless.** The caller must serialize decisions, durably reserve the
//! canonical bytes before signing, and persist the result before replying.
//! This crate alone cannot prevent double signing.
//!
//! The signed bytes have their own length prefix. This is independent of the
//! length prefix on the outer [`Message`] handled by `cometbft-p2p`.
//!
//! See [CometBFT v0.38.27](https://github.com/cometbft/cometbft/tree/v0.38.27/privval).

#![forbid(unsafe_code)]
#![warn(missing_docs, clippy::panic, clippy::unwrap_used)]

pub mod canonical;
#[cfg(feature = "celestia")]
pub mod celestia;
mod signing;

pub use ed25519_dalek::{Signature, Signer, VerifyingKey};
pub use signing::{Position, SignRequest, Step, check_vote_response_size};

use prost::Message as _;
use sha2::{Digest, Sha256};
use tendermint_proto::v0_38::{
    crypto::{PublicKey, public_key},
    privval::{self, message::Sum},
};

/// The standard v0.38 envelope used by synchronous and asynchronous transports.
pub use tendermint_proto::v0_38::privval::Message;

/// Maximum protobuf body accepted by the v0.38.27 socket signer endpoint.
/// The outer length delimiter does not count toward this limit.
/// See [signer_endpoint.go](https://github.com/cometbft/cometbft/blob/v0.38.27/privval/signer_endpoint.go#L95).
pub const MAX_MESSAGE_SIZE: usize = 10 * 1024;

/// A validated local chain and Ed25519 consensus key, independent of peer identity.
#[derive(Debug)]
pub struct Validator {
    chain_id: String,
    key: VerifyingKey,
    address: [u8; 20],
}

/// Result of interpreting a request. No private key has been used at this point.
#[derive(Debug)]
pub enum Action {
    /// Return a ping or public key response without invoking a signer.
    Reply(Message),
    /// Consult the signing journal before producing or replaying signatures.
    Sign(SignRequest),
}

impl Validator {
    /// Bind the exact chain ID and public key obtained from local configuration.
    pub fn new(chain_id: impl Into<String>, key: VerifyingKey) -> Result<Self, Error> {
        let chain_id = chain_id.into();
        if chain_id.is_empty() || chain_id.len() > 50 {
            return Err(Error::ChainId);
        }

        // CometBFT Ed25519 addresses are the first 20 bytes of SHA-256 of
        // the raw public key. A vote carries this address outside its sign bytes.
        let digest = Sha256::digest(key.as_bytes());
        let mut address = [0; 20];
        address.copy_from_slice(&digest[..20]);

        Ok(Self {
            chain_id,
            key,
            address,
        })
    }

    /// Decode exactly one length-delimited privval record from a byte buffer.
    /// For an already framed transport, pass the decoded message to [`Self::prepare`].
    pub fn decode(&self, mut record: &[u8]) -> Result<Action, Error> {
        let len = prost::decode_length_delimiter(&mut record)?;
        if len != record.len() || len > MAX_MESSAGE_SIZE {
            return Err(Error::MessageSize);
        }
        self.prepare(Message::decode(record)?)
    }

    /// Process a decoded privval envelope from a synchronous or async message reader.
    ///
    /// Only the four standard v0.38 requests are accepted. Ping has no chain ID.
    pub fn prepare(&self, message: Message) -> Result<Action, Error> {
        if message.encoded_len() > MAX_MESSAGE_SIZE {
            return Err(Error::MessageSize);
        }
        match message.sum.ok_or(Error::Request)? {
            Sum::PingRequest(_) => Ok(Action::Reply(reply(Sum::PingResponse(
                privval::PingResponse {},
            )))),
            Sum::PubKeyRequest(req) => {
                self.check_chain(&req.chain_id)?;
                let key = public_key::Sum::Ed25519(self.key.to_bytes().to_vec());
                Ok(Action::Reply(reply(Sum::PubKeyResponse(
                    privval::PubKeyResponse {
                        pub_key: Some(PublicKey { sum: Some(key) }),
                        error: None,
                    },
                ))))
            }
            Sum::SignProposalRequest(req) => {
                self.check_chain(&req.chain_id)?;
                self.proposal(req.proposal.ok_or(Error::Request)?)
                    .map(Action::Sign)
            }
            Sum::SignVoteRequest(req) => {
                self.check_chain(&req.chain_id)?;
                self.vote(req.vote.ok_or(Error::Request)?).map(Action::Sign)
            }
            _ => Err(Error::Request),
        }
    }

    fn check_chain(&self, chain_id: &str) -> Result<(), Error> {
        if chain_id == self.chain_id {
            Ok(())
        } else {
            Err(Error::ChainId)
        }
    }
}

fn reply(sum: Sum) -> Message {
    Message { sum: Some(sum) }
}

/// Errors interpreting a remote validator request or completing a signature.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A wire record could not be decoded.
    #[error("invalid privval protobuf")]
    Decode(#[from] prost::DecodeError),
    /// Unexpected framing or body size.
    #[error("invalid privval message length")]
    MessageSize,
    /// Missing payload, response, or unsupported operation.
    #[error("expected a privval request")]
    Request,
    /// Invalid local chain ID or a request for a different chain.
    #[error("invalid or unexpected chain ID")]
    ChainId,
    /// The vote is for a different key or has an invalid validator index.
    #[error("invalid validator address or index")]
    Validator,
    /// The type, height, round, or proposal proof-of-lock round is invalid.
    #[error("invalid consensus position")]
    Position,
    /// A block ID is incomplete, or a proposal lacks a block.
    #[error("invalid block ID")]
    BlockId,
    /// The timestamp is missing or outside the protobuf range.
    #[error("invalid consensus timestamp")]
    Timestamp,
    /// An extension or its signature is missing or unexpected.
    #[error("invalid vote extension or extension signature")]
    Extension,
    /// The signing provider failed.
    #[error("Ed25519 signing failed")]
    Signing(#[source] ed25519_dalek::SignatureError),
    /// A signature did not verify against the bound key and canonical bytes.
    #[error("invalid Ed25519 signature")]
    Signature,
}
