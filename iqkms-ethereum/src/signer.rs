//! iqkms Ethereum RPC service.

use crate::Error;
use proto::ethereum::{SignDigestRequest, SignEip155Request, Signature, signer_server::Signer};
use signing::{VerifyingKey, signature::ecdsa::secp256k1};
use tonic::{Request, Response, Status};
use tower::{Service, ServiceExt};
use tracing::trace;
use types::{BoxError, Bytes, ethereum::Address};

/// Signer gRPC service.
pub struct SignerService<S> {
    /// Reference to the signer service.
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

    /// Parse the given string as an Ethereum address and look up the
    /// corresponding key in the keyring.
    async fn sign_digest(&self, address: Address, digest: Bytes) -> Result<Signature, Error> {
        let request = signing::Request::SignPrehash {
            key_handle: address.into(),
            prehash: digest.clone(),
        };

        let signing::Response::SignPrehash {
            signature,
            verifying_key: VerifyingKey::EcdsaSecp256k1(verifying_key),
        } = self.call_service(request).await?;

        // The signer may only supply (r, s). Recover the parity bit by
        // matching the recovered public key with the configured key.
        let digest = <[u8; 32]>::try_from(digest.as_ref()).map_err(|_| Error::DigestMalformed)?;
        let signature = secp256k1::Signature::from_slice(&signature)?;
        let id = secp256k1::RecoveryId::trial_recovery_from_prehash(
            &verifying_key,
            &digest,
            &signature,
        )?;

        // Ethereum encodes only the y parity in v, so neither of the
        // recovery IDs that require x reduction can be represented.
        if id.is_x_reduced() {
            return Err(signing::Error.into());
        }
        let r = signature.r().to_bytes().to_vec();
        let s = signature.s().to_bytes().to_vec();
        let v = id.to_byte() + 27;

        Ok(Signature { r, s, v: v.into() })
    }

    /// Make a request to the signing service.
    async fn call_service(&self, req: signing::Request) -> signing::Result<signing::Response> {
        self.signing_service
            .clone()
            .ready()
            .await
            .map_err(signing::Error::from)?
            .call(req)
            .await
            .map_err(Into::into)
    }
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
        trace!("sign_digest[{:?}]: {:?}", request.remote_addr(), request);

        let request = request.into_inner();
        let address = request.address.parse::<Address>().map_err(Error::from)?;

        Ok(self
            .sign_digest(address, request.digest.into())
            .await
            .map(Response::new)?)
    }

    async fn sign_eip155(
        &self,
        request: Request<SignEip155Request>,
    ) -> Result<Response<Signature>, Status> {
        trace!("sign_eip155[{:?}]: {:?}", request.remote_addr(), request);

        let request = request.into_inner();
        let address = request.address.parse::<Address>().map_err(Error::from)?;

        // Compute signature and apply EIP-155
        let mut signature = self.sign_digest(address, request.digest.into()).await?;
        signature.v = (request.chain_id * 2 + 35) + ((signature.v - 1) % 2);
        Ok(Response::new(signature))
    }
}
