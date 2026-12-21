//! Ethereum digest signing over gRPC.
//!
//! The caller prepares the signing hash. Use the `alloy-signer-iqkms` adapter
//! to sign messages, typed data, or transactions with their standard encodings.

pub use types::ethereum::{Address, B256, ChainId, Signature};

use crate::{Error, StdError};
use proto::ethereum::{SignDigestRequest, SignEip155Request, Signature as WireSignature};
use tonic::{Status, transport};

type Inner = proto::ethereum::signer_client::SignerClient<transport::Channel>;

/// Ethereum client. Clones share a multiplexed gRPC channel.
#[derive(Clone, Debug)]
pub struct SignerClient {
    inner: Inner,
}

impl SignerClient {
    /// Connect to an iqkms endpoint.
    pub async fn connect<D>(dst: D) -> Result<Self, transport::Error>
    where
        D: TryInto<transport::Endpoint>,
        D::Error: Into<StdError>,
    {
        Inner::connect(dst).await.map(Into::into)
    }

    /// Sign a prepared digest and verify the recovered address.
    ///
    /// This method does no additional hashing or domain separation.
    pub async fn sign_digest(
        &mut self,
        address: Address,
        digest: B256,
    ) -> Result<Signature, Error> {
        let request = SignDigestRequest {
            address: address.to_string(),
            digest: digest.to_vec(),
        };
        let response = self.inner.sign_digest(request).await?.into_inner();
        verify_response(response, address, digest, 27)
    }

    /// Use the legacy [EIP-155] RPC with a digest that already commits to
    /// `chain_id`. Check the returned chain ID and translate v to Alloy parity.
    ///
    /// The RPC only changes v. The caller must hash the nine-field signing
    /// payload, including the chain ID, before making the request.
    ///
    /// [EIP-155]: https://eips.ethereum.org/EIPS/eip-155#specification
    pub async fn sign_digest_with_eip155(
        &mut self,
        address: Address,
        digest: B256,
        chain_id: ChainId,
    ) -> Result<Signature, Error> {
        // The wire format uses a u64 for v = 2 * chain_id + 35 + parity.
        // Both parity values must fit before we ask the server to sign.
        let base = chain_id
            .checked_mul(2)
            .and_then(|n| n.checked_add(35))
            .filter(|n| *n < u64::MAX)
            .ok_or_else(|| Status::invalid_argument("chain ID exceeds EIP-155 RPC range"))?;
        let request = SignEip155Request {
            address: address.to_string(),
            digest: digest.to_vec(),
            chain_id,
        };
        let response = self.inner.sign_eip155(request).await?.into_inner();
        verify_response(response, address, digest, base)
    }
}

impl From<Inner> for SignerClient {
    fn from(inner: Inner) -> Self {
        Self { inner }
    }
}

/// Only v and v + 1 for the requested domain represent valid parity bits.
/// Recovering the address also checks the signature against the original hash.
fn verify_response(
    wire: WireSignature,
    address: Address,
    digest: B256,
    base: u64,
) -> Result<Signature, Error> {
    let malformed = || Status::data_loss("invalid Ethereum signature from iqkms");
    let parity = match wire.v.checked_sub(base) {
        Some(0) => false,
        Some(1) => true,
        _ => return Err(malformed().into()),
    };

    let r = B256::try_from(wire.r.as_slice()).map_err(|_| malformed())?;
    let s = B256::try_from(wire.s.as_slice()).map_err(|_| malformed())?;
    let signature = Signature::from_scalars_and_parity(r, s, parity);

    // The server supplies the canonical low-s form required for Ethereum
    // transactions (EIP-2). Do not silently change the wire signature.
    if signature.normalize_s().is_some()
        || signature
            .recover_address_from_prehash(&digest)
            .map_err(|_| malformed())?
            != address
    {
        return Err(malformed().into());
    }
    Ok(signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ErrorCode;

    fn fixture() -> (WireSignature, Address, B256) {
        // Public test vector from https://eips.ethereum.org/EIPS/eip-155#example
        let r = "28ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276";
        let s = "67cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83";
        let signature = WireSignature {
            r: r.parse::<B256>().expect("fixture r").to_vec(),
            s: s.parse::<B256>().expect("fixture s").to_vec(),
            v: 37,
        };
        let address = "0x9d8a62f656a8d1615c1294fd71e9cfb3e4855a4f"
            .parse()
            .expect("fixture address");
        let hash = "daf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53"
            .parse()
            .expect("fixture hash");
        (signature, address, hash)
    }

    #[test]
    fn verify_legacy_response() {
        let (wire, address, digest) = fixture();
        assert!(
            !verify_response(wire.clone(), address, digest, 37)
                .expect("legacy response")
                .v()
        );
        assert!(verify_response(wire.clone(), Address::ZERO, digest, 37).is_err());
        assert!(verify_response(wire.clone(), address, B256::ZERO, 37).is_err());
        assert!(verify_response(wire.clone(), address, digest, 39).is_err());
        assert!(verify_response(wire, address, digest, 27).is_err());
    }

    #[test]
    fn reject_malformed_responses() {
        let (wire, address, digest) = fixture();
        let reject = |w| {
            let err = verify_response(w, address, digest, 37).expect_err("invalid response");
            assert_eq!(err.code(), ErrorCode::DataLoss);
        };
        for v in [0, 1, 27, 36, 38, 39, u64::MAX] {
            reject(WireSignature { v, ..wire.clone() });
        }
        for len in [0, 31, 32, 33] {
            reject(WireSignature {
                r: vec![0; len],
                ..wire.clone()
            });
            reject(WireSignature {
                s: vec![0; len],
                ..wire.clone()
            });
        }
        reject(WireSignature {
            s: vec![0xff; 32],
            ..wire
        });
    }
}
