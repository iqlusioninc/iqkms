//! Celestia's opt-in privval envelope and domain-separated signing bytes.
//!
//! [Celestia Core](https://github.com/celestiaorg/celestia-core/blob/v0.44.0-rc0/proto/tendermint/privval/types.proto)
//! extends the outer oneof with tags 9 and 10. The eight standard messages
//! still use upstream v0.38 types. Tags 9 and 10 *inside* a vote mean the
//! vote extension and its signature, independently of the outer envelope.
//!
//! This adapter is for callers which already speak the extended protocol.
//! Enabling it does not add a raw signing operation to [`crate::Validator`].

use crate::Error;
use prost::Message as _;
use tendermint_proto::v0_38::privval;

/// A single Celestia remote signer request or response.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct Message {
    /// The selected RPC operation.
    #[prost(oneof = "Sum", tags = "1, 2, 3, 4, 5, 6, 7, 8, 9, 10")]
    pub sum: Option<Sum>,
}

/// Payloads in the extended privval envelope.
#[derive(Clone, PartialEq, Eq, prost::Oneof)]
pub enum Sum {
    /// Query the consensus public key.
    #[prost(message, tag = "1")]
    PubKeyRequest(privval::PubKeyRequest),
    /// Return the consensus public key.
    #[prost(message, tag = "2")]
    PubKeyResponse(privval::PubKeyResponse),
    /// Sign a vote.
    #[prost(message, tag = "3")]
    SignVoteRequest(privval::SignVoteRequest),
    /// Return a signed vote.
    #[prost(message, tag = "4")]
    SignedVoteResponse(privval::SignedVoteResponse),
    /// Sign a block proposal.
    #[prost(message, tag = "5")]
    SignProposalRequest(privval::SignProposalRequest),
    /// Return a signed proposal.
    #[prost(message, tag = "6")]
    SignedProposalResponse(privval::SignedProposalResponse),
    /// Check liveness.
    #[prost(message, tag = "7")]
    PingRequest(privval::PingRequest),
    /// Acknowledge a ping.
    #[prost(message, tag = "8")]
    PingResponse(privval::PingResponse),
    /// Request a domain-separated signature.
    #[prost(message, tag = "9")]
    SignRawBytesRequest(SignRawBytesRequest),
    /// Return a domain-separated signature.
    #[prost(message, tag = "10")]
    SignedRawBytesResponse(SignedRawBytesResponse),
}

/// Additional signing request used for Celestia block propagation.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct SignRawBytesRequest {
    /// Chain on which the request originated.
    #[prost(string, tag = "1")]
    pub chain_id: String,
    /// Application payload, before domain separation.
    #[prost(bytes = "vec", tag = "2")]
    pub raw_bytes: Vec<u8>,
    /// Identifier of the application operation, e.g. `compactBlockDigest`.
    #[prost(string, tag = "3")]
    pub unique_id: String,
}

impl SignRawBytesRequest {
    /// Compute [Celestia sign bytes](https://github.com/celestiaorg/celestia-core/blob/v0.44.0-rc0/types/priv_validator.go#L27-L58).
    /// The caller is responsible for authorizing the operation and key.
    pub fn sign_bytes(&self, expected_chain_id: &str) -> Result<Vec<u8>, Error> {
        if self.chain_id.is_empty() || self.chain_id != expected_chain_id {
            return Err(Error::ChainId);
        }
        if self.raw_bytes.is_empty() || self.unique_id.is_empty() {
            return Err(Error::Request);
        }

        // Prefix the length-delimited inner request. Neither the prefix
        // nor the outer RPC tag contributes to the encoded request length.
        let mut bytes = b"COMET::RAW_BYTES::SIGN".to_vec();
        self.encode_length_delimited(&mut bytes)
            .map_err(|_| Error::MessageSize)?;
        Ok(bytes)
    }
}

/// Result of a Celestia raw signing request.
#[derive(Clone, PartialEq, Eq, prost::Message)]
pub struct SignedRawBytesResponse {
    /// Signature over the complete domain-separated message on success.
    #[prost(bytes = "vec", tag = "1")]
    pub signature: Vec<u8>,
    /// Remote error on failure.
    #[prost(message, optional, tag = "2")]
    pub error: Option<privval::RemoteSignerError>,
}
