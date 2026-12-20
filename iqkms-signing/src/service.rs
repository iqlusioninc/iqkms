use crate::{Error, Result, VerifyingKey};
use std::{
    future::Ready,
    task::{Context, Poll},
};
use tower::Service;
use types::Bytes;

#[cfg(feature = "ethereum")]
use crate::keyring::Keyring;
#[cfg(feature = "ethereum")]
use types::ethereum;

/// Tower service which controls access to the signing keyring.
#[derive(Debug, Default)]
pub struct SigningService {
    /// Signing keyring.
    #[cfg(feature = "ethereum")]
    keyring: Keyring,
}

impl SigningService {
    /// Create new [`SigningService`] with an empty keyring.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a secp256k1 signer by its derived Ethereum address.
    ///
    /// A duplicate address returns [`Error::DuplicateKey`] and leaves the first
    /// signer in place. Register keys before wrapping the service in a buffer.
    #[cfg(feature = "ethereum")]
    pub fn add_secp256k1(
        &mut self,
        key: crypto::signature::ecdsa::secp256k1::SigningKey,
    ) -> Result<()> {
        self.keyring.add(key.into())
    }

    /// Sign the given prehash using the key with the given handle.
    #[cfg(feature = "ethereum")]
    fn sign_prehash(&self, key_handle: KeyHandle, prehash: &[u8; 32]) -> Result<Response> {
        let signing_key = match key_handle {
            KeyHandle::Ethereum(eth_addr) => self.keyring.find_by_eth_address(&eth_addr)?,
        };

        let verifying_key = signing_key.verifying_key();
        let signature = signing_key.sign_prehash(prehash)?;

        Ok(Response::SignPrehash {
            signature,
            verifying_key,
        })
    }
}

impl Service<Request> for SigningService {
    type Response = Response;
    type Error = Error;
    type Future = Ready<Result<Response>>;

    fn poll_ready(&mut self, _ctx: &mut Context<'_>) -> Poll<Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request) -> Self::Future {
        match request {
            #[cfg(feature = "ethereum")]
            Request::SignPrehash {
                key_handle,
                prehash,
            } => std::future::ready(self.sign_prehash(key_handle, &prehash)),
        }
    }
}

/// Requests to the signing service.
#[allow(missing_docs)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// Sign the provided prehash.
    #[cfg(feature = "ethereum")]
    SignPrehash {
        /// Handle to the given signing key.
        key_handle: KeyHandle,

        /// Message prehash to be signed.
        prehash: [u8; 32],
    },
}

/// Responses from the signing service.
#[allow(missing_docs)]
#[derive(Debug)]
pub enum Response {
    SignPrehash {
        /// Verifying key which corresponds to this signer.
        verifying_key: VerifyingKey,

        /// Resulting algorithm-specific signature, serialized as bytes.
        signature: Bytes,
    },
}

/// Public identifier used to select a key. The caller must authorize its use separately.
#[derive(Clone, Debug, Eq, Hash, PartialEq, PartialOrd, Ord)]
pub enum KeyHandle {
    /// Key identified by its Ethereum address, e.g.
    /// `0x27b1fdb04752bbc536007a920d24acb045561c26`
    #[cfg(feature = "ethereum")]
    Ethereum(ethereum::Address),
}

#[cfg(feature = "ethereum")]
impl From<ethereum::Address> for KeyHandle {
    fn from(eth_addr: ethereum::Address) -> KeyHandle {
        KeyHandle::Ethereum(eth_addr)
    }
}

#[cfg(all(test, feature = "ethereum"))]
mod tests {
    use super::*;
    use crypto::signature::{
        self,
        ecdsa::secp256k1::{Secp256k1Signer, Signature, SigningKey, VerifyingKey},
        hazmat::PrehashSigner,
    };

    // The duplicate advertises the same public key but cannot sign. A successful
    // request after registration fails must still use the original provider.
    struct Unavailable(VerifyingKey);

    impl Secp256k1Signer for Unavailable {
        fn verifying_key(&self) -> VerifyingKey {
            self.0
        }
    }

    impl PrehashSigner<Signature> for Unavailable {
        fn sign_prehash(&self, _: &[u8]) -> signature::Result<Signature> {
            Err(signature::Error::new())
        }
    }

    #[test]
    fn duplicate_registration_preserves_the_original_signer() {
        // Scalar one selects the secp256k1 generator, with a known Ethereum address.
        let mut scalar = [0u8; 32];
        scalar[31] = 1;
        let key = SigningKey::from_bytes(&scalar).expect("valid test scalar");
        let duplicate = SigningKey::new(Box::new(Unavailable(key.verifying_key())));
        let mut service = SigningService::new();
        service.add_secp256k1(key).expect("first registration");
        assert_eq!(service.add_secp256k1(duplicate), Err(Error::DuplicateKey));

        let address = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"
            .parse::<ethereum::Address>()
            .expect("valid test address");
        service
            .sign_prehash(address.into(), &[12; 32])
            .expect("original signer");
    }
}
