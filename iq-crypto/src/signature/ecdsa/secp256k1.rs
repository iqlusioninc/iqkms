//! ECDSA/secp256k1 support.

pub use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};

use crate::{Error, Result};
use alloc::boxed::Box;
use core::fmt;
use signature::hazmat::PrehashSigner;

/// ECDSA/secp256k1 signing key.
pub struct SigningKey {
    inner: Box<dyn Secp256k1Signer + Send + Sync>,
}

impl SigningKey {
    /// Initialize from a provided signer object.
    ///
    /// Use [`SigningKey::from_bytes`] to initialize from a raw private key.
    pub fn new(signer: Box<dyn Secp256k1Signer + Send + Sync>) -> Self {
        Self { inner: signer }
    }

    /// Initialize from a 32-byte big-endian scalar.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        // The slice constructor accepts shorter scalars by left-padding them.
        // Preserve the fixed-width encoding expected by the keyring.
        let bytes = <&[u8; 32]>::try_from(bytes).map_err(|_| Error)?;
        let signing_key = k256::ecdsa::SigningKey::from_bytes(bytes.into())?;
        Ok(Self::new(Box::new(signing_key)))
    }

    /// Get the verifying key that corresponds to this signing key.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.inner.verifying_key()
    }
}

impl TryFrom<pkcs8::PrivateKeyInfo<'_>> for SigningKey {
    type Error = pkcs8::Error;

    fn try_from(private_key: pkcs8::PrivateKeyInfo<'_>) -> pkcs8::Result<Self> {
        k256::ecdsa::SigningKey::try_from(private_key).map(|key| Self::new(Box::new(key)))
    }
}

impl TryFrom<&[u8]> for SigningKey {
    type Error = Error;

    fn try_from(bytes: &[u8]) -> Result<Self> {
        Self::from_bytes(bytes)
    }
}

impl PrehashSigner<Signature> for SigningKey {
    fn sign_prehash(&self, prehash: &[u8]) -> signature::Result<Signature> {
        self.inner.sign_prehash(prehash)
    }
}

impl PrehashSigner<(Signature, RecoveryId)> for SigningKey {
    fn sign_prehash(&self, prehash: &[u8]) -> signature::Result<(Signature, RecoveryId)> {
        let prehash = <[u8; 32]>::try_from(prehash).map_err(|_| signature::Error::new())?;
        let sig = PrehashSigner::<Signature>::sign_prehash(self, &prehash)?;

        // External signers can return only (r, s). Match the recovered key to
        // the configured public key to obtain the corresponding recovery ID.
        let id = RecoveryId::trial_recovery_from_prehash(&self.verifying_key(), &prehash, &sig)?;
        Ok((sig, id))
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("verifying_key", &self.verifying_key())
            .finish()
    }
}

/// ECDSA/secp256k1 signer
pub trait Secp256k1Signer: PrehashSigner<Signature> {
    /// Get the ECDSA verifying key for this signer
    fn verifying_key(&self) -> VerifyingKey;
}

impl<T> Secp256k1Signer for T
where
    T: PrehashSigner<Signature>,
    VerifyingKey: for<'a> From<&'a T>,
{
    fn verifying_key(&self) -> VerifyingKey {
        self.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_width_scalars() {
        assert!(SigningKey::from_bytes(&[0x46; 31]).is_err());
        assert!(SigningKey::from_bytes(&[0x46; 33]).is_err());
    }

    #[test]
    fn recoverable_prehash() {
        // Public example key, signing hash, and signature from
        // https://eips.ethereum.org/EIPS/eip-155#example
        let key = SigningKey::from_bytes(&[0x46; 32]).expect("example key");
        let hash = [
            0xda, 0xf5, 0xa7, 0x79, 0xae, 0x97, 0x2f, 0x97, 0x21, 0x97, 0x30, 0x3d, 0x7b, 0x57,
            0x47, 0x46, 0xc7, 0xef, 0x83, 0xea, 0xda, 0xc0, 0xf2, 0x79, 0x1a, 0xd2, 0x3d, 0xb9,
            0x2e, 0x4c, 0x8e, 0x53,
        ];
        let expected = concat!(
            "28ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276",
            "67cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83"
        )
        .parse::<Signature>()
        .expect("example signature");

        // The example gives v = 37 for chain ID 1, so v - 35 - 2 * 1 = 0.
        let (sig, id): (Signature, RecoveryId) =
            key.sign_prehash(&hash).expect("sign example digest");
        assert_eq!(sig, expected);
        assert_eq!(id.to_byte(), 0);
        assert_eq!(
            VerifyingKey::recover_from_prehash(&hash, &sig, id).expect("recover example key"),
            key.verifying_key()
        );
    }
}
