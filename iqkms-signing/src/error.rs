//! Signing service errors.

use std::fmt;

/// Result type with the `iqkms-signing` crate's [`Error`] type.
pub type Result<T> = std::result::Result<T, Error>;

/// Failure to register, find, or use a signer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Another signer already owns this key or address.
    DuplicateKey,
    /// No registered key matches the requested handle.
    KeyNotFound,
    /// The provider could not produce a signature.
    SigningFailed,
}

impl std::error::Error for Error {}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::DuplicateKey => "duplicate signing key",
            Self::KeyNotFound => "signing key not found",
            Self::SigningFailed => "signing operation failed",
        })
    }
}
