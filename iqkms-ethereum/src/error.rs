//! Ethereum RPC errors.

use std::fmt;
use types::BoxError;

/// Result type for the Ethereum RPC service.
pub type Result<T> = std::result::Result<T, Error>;

/// Failures reported without including request contents or provider details.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid Ethereum address or invalid mixed-case checksum.
    AddressMalformed,
    /// A digest must contain exactly 32 bytes.
    DigestMalformed,
    /// The legacy RPC cannot represent both recovery values for this chain.
    ChainIdOutOfRange,
    /// No registered signer corresponds to this address.
    SigningKeyNotFound,
    /// The signing provider failed or returned an invalid signature.
    SigningFailed,
    /// The buffered signing service is unavailable.
    Unavailable,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AddressMalformed => "invalid Ethereum address",
            Self::DigestMalformed => "expected a 32-byte digest",
            Self::ChainIdOutOfRange => "chain ID exceeds the EIP-155 RPC range",
            Self::SigningKeyNotFound => "signing key not found",
            Self::SigningFailed => "signing operation failed",
            Self::Unavailable => "signing service unavailable",
        })
    }
}

impl std::error::Error for Error {}

impl From<Error> for tonic::Status {
    fn from(error: Error) -> Self {
        let code = match error {
            Error::AddressMalformed | Error::DigestMalformed | Error::ChainIdOutOfRange => {
                tonic::Code::InvalidArgument
            }
            Error::SigningKeyNotFound => tonic::Code::NotFound,
            Error::SigningFailed => tonic::Code::Internal,
            Error::Unavailable => tonic::Code::Unavailable,
        };
        Self::new(code, error.to_string())
    }
}

impl From<BoxError> for Error {
    fn from(error: BoxError) -> Self {
        // Tower boxes the service's typed errors alongside transport failures.
        match error.downcast_ref::<signing::Error>() {
            Some(signing::Error::KeyNotFound) => Self::SigningKeyNotFound,
            Some(_) => Self::SigningFailed,
            None => Self::Unavailable,
        }
    }
}
