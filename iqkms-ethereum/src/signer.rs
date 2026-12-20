//! Ethereum digest RPCs. Recover the parity bit against the selected public
//! key and encode it as the legacy wire format requires.

use crate::Error;
use proto::ethereum::{SignDigestRequest, SignEip155Request, Signature, signer_server::Signer};
use signing::{VerifyingKey, signature::ecdsa::secp256k1};
use tonic::{Request, Response, Status};
use tower::{Service, ServiceExt};
use types::{BoxError, ethereum::Address};

/// Ethereum digest signer backed by a Tower signing service.
pub struct SignerService<S> {
    signing_service: S,
}

impl<S> SignerService<S>
where
    S: Service<signing::Request, Response = signing::Response, Error = BoxError>
        + Clone
        + Send
        + Sync
        + 'static,
    S::Future: Send,
{
    /// Create a new RPC service with the given keyring.
    pub fn new(signing_service: S) -> Self {
        Self { signing_service }
    }

    async fn sign(
        &self,
        address: &str,
        digest: Vec<u8>,
        chain_id: Option<u64>,
    ) -> Result<Signature, Error> {
        // Check the complete wire request before asking a provider to sign.
        let address = parse_address(address)?;
        let prehash = <[u8; 32]>::try_from(digest).map_err(|_| Error::DigestMalformed)?;
        let (even, odd) = recovery_values(chain_id)?;

        let request = signing::Request::SignPrehash {
            key_handle: address.into(),
            prehash,
        };
        let signing::Response::SignPrehash {
            signature,
            verifying_key: VerifyingKey::EcdsaSecp256k1(key),
        } = self.signing_service.clone().oneshot(request).await?;

        // A provider must answer for the requested account. Normalize s before
        // recovery because the low-s form required by EIP-2 can change parity.
        // https://eips.ethereum.org/EIPS/eip-2#specification
        if Address::from_public_key(&key) != address {
            return Err(Error::SigningFailed);
        }
        let signature =
            secp256k1::Signature::from_slice(&signature).map_err(|_| Error::SigningFailed)?;
        let signature = signature.normalize_s().unwrap_or(signature);

        // An external signer can return only (r, s). Find the recovery ID that
        // reproduces its public key. Ethereum encodes just y parity, so an ID
        // that also requires the x-coordinate reduction bit cannot be sent.
        let id = secp256k1::RecoveryId::trial_recovery_from_prehash(&key, &prehash, &signature)
            .map_err(|_| Error::SigningFailed)?;
        if id.is_x_reduced() {
            return Err(Error::SigningFailed);
        }

        Ok(Signature {
            r: signature.r().to_bytes().to_vec(),
            s: signature.s().to_bytes().to_vec(),
            v: if id.is_y_odd() { odd } else { even },
        })
    }
}

/// Accept an unchecksummed single-case address or verify a mixed-case EIP-55
/// checksum. Both forms require the wire format's lowercase `0x` prefix.
fn parse_address(value: &str) -> Result<Address, Error> {
    let digits = value.strip_prefix("0x").ok_or(Error::AddressMalformed)?;
    if digits.bytes().any(|c| c.is_ascii_lowercase())
        && digits.bytes().any(|c| c.is_ascii_uppercase())
    {
        Address::parse_checksummed(value, None).map_err(|_| Error::AddressMalformed)
    } else {
        value.parse().map_err(|_| Error::AddressMalformed)
    }
}

/// Return the two wire values for even and odd y. The plain digest RPC uses
/// 27 and 28. [EIP-155] encodes the chain ID as `2 * chain_id + 35 + parity`.
/// Require both possible outcomes to fit in the protobuf uint64 field.
///
/// [EIP-155]: https://eips.ethereum.org/EIPS/eip-155#specification
fn recovery_values(chain_id: Option<u64>) -> Result<(u64, u64), Error> {
    let Some(chain_id) = chain_id else {
        return Ok((27, 28));
    };
    let even = chain_id
        .checked_mul(2)
        .and_then(|n| n.checked_add(35))
        .ok_or(Error::ChainIdOutOfRange)?;
    let odd = even.checked_add(1).ok_or(Error::ChainIdOutOfRange)?;
    Ok((even, odd))
}

#[tonic::async_trait]
impl<S> Signer for SignerService<S>
where
    S: Service<signing::Request, Response = signing::Response, Error = BoxError>
        + Clone
        + Send
        + Sync
        + 'static,
    S::Future: Send,
{
    async fn sign_digest(
        &self,
        request: Request<SignDigestRequest>,
    ) -> Result<Response<Signature>, Status> {
        let request = request.into_inner();
        Ok(Response::new(
            self.sign(&request.address, request.digest, None).await?,
        ))
    }

    async fn sign_eip155(
        &self,
        request: Request<SignEip155Request>,
    ) -> Result<Response<Signature>, Status> {
        let request = request.into_inner();
        Ok(Response::new(
            self.sign(&request.address, request.digest, Some(request.chain_id))
                .await?,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tonic::Code;

    #[test]
    fn address_encoding() {
        // EIP-55 test case. An unchecksummed address still needs all 40 digits.
        let checksummed = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
        let address = parse_address(checksummed).expect("EIP-55 example");
        assert_eq!(address.to_string(), checksummed);
        assert_eq!(
            parse_address(&checksummed.to_ascii_lowercase()),
            Ok(address)
        );
        assert_eq!(
            format!("{:x}", Address::ZERO),
            "0000000000000000000000000000000000000000"
        );
        for malformed in [
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAED",
            "5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "0xdeadbeef",
        ] {
            assert_eq!(parse_address(malformed), Err(Error::AddressMalformed));
        }
    }

    #[test]
    fn both_recovery_values_must_fit() {
        assert_eq!(recovery_values(None), Ok((27, 28)));
        assert_eq!(recovery_values(Some(1)), Ok((37, 38)));
        let max = (u64::MAX - 36) / 2;
        assert_eq!(recovery_values(Some(max)), Ok((u64::MAX - 2, u64::MAX - 1)));
        assert_eq!(
            recovery_values(Some(max + 1)),
            Err(Error::ChainIdOutOfRange)
        );
        assert_eq!(
            recovery_values(Some(u64::MAX)),
            Err(Error::ChainIdOutOfRange)
        );
    }

    #[tokio::test]
    async fn provider_response_must_match_the_account_and_digest() {
        use signing::signature::hazmat::PrehashSigner;

        // Return one valid response to every request. Only the original
        // account and digest should pass the server's recovery checks.
        let key = secp256k1::SigningKey::from_bytes(&[0x46; 32]).expect("test key");
        let public_key = key.verifying_key();
        let address = Address::from_public_key(&public_key);
        let signature: secp256k1::Signature = key.sign_prehash(&[1; 32]).expect("test signature");
        // A provider may use the high-s representation. The service must
        // normalize it before recovering the parity sent to the caller.
        let (r, s) = signature.split_scalars();
        let high_s = secp256k1::Signature::from_scalars(r.to_bytes(), (-s).to_bytes())
            .expect("high-s provider fixture");
        assert_eq!(high_s.normalize_s(), Some(signature));
        let service = SignerService::new(tower::service_fn(move |_: signing::Request| {
            std::future::ready(Ok::<_, BoxError>(signing::Response::SignPrehash {
                signature: high_s.to_vec().into(),
                verifying_key: VerifyingKey::EcdsaSecp256k1(public_key),
            }))
        }));

        for (account, byte) in [(Address::ZERO, 1), (address, 2), (address, 1)] {
            let result = service
                .sign_digest(Request::new(SignDigestRequest {
                    address: account.to_string(),
                    digest: vec![byte; 32],
                }))
                .await;
            if account == address && byte == 1 {
                let wire = result.expect("matching digest and account").into_inner();
                assert_eq!(wire.s, signature.s().to_bytes().to_vec());
                let id = secp256k1::RecoveryId::new(wire.v == 28, false);
                assert!(matches!(wire.v, 27 | 28));
                assert_eq!(
                    secp256k1::VerifyingKey::recover_from_prehash(&[1; 32], &signature, id)
                        .expect("normalized recovery parity"),
                    public_key
                );
            } else {
                assert_eq!(
                    result.expect_err("mismatched provider response").code(),
                    Code::Internal
                );
            }
        }
    }

    #[tokio::test]
    async fn invalid_inputs_never_reach_the_signer() {
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let service = SignerService::new(tower::service_fn(move |_: signing::Request| {
            count.fetch_add(1, Ordering::Relaxed);
            async { Err::<signing::Response, BoxError>(signing::Error::KeyNotFound.into()) }
        }));

        for (length, chain_id) in [(31, 1), (33, 1), (32, u64::MAX)] {
            let request = Request::new(SignEip155Request {
                address: Address::ZERO.to_string(),
                digest: vec![0; length],
                chain_id,
            });
            let error = service
                .sign_eip155(request)
                .await
                .expect_err("invalid input");
            assert_eq!(error.code(), Code::InvalidArgument);
        }
        assert_eq!(calls.load(Ordering::Relaxed), 0);

        let request = Request::new(SignDigestRequest {
            address: Address::ZERO.to_string(),
            digest: vec![0; 32],
        });
        let error = service
            .sign_digest(request)
            .await
            .expect_err("unknown address");
        assert_eq!(error.code(), Code::NotFound);
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }
}
