//! Asynchronous Ethereum signing with Alloy and iqkms.

#![cfg_attr(docsrs, feature(doc_cfg))]
#![doc = include_str!("../README.md")]
#![doc(
    html_logo_url = "https://raw.githubusercontent.com/iqlusioninc/iqkms/main/.img/iqkms-sq.svg"
)]
#![forbid(unsafe_code)]
#![warn(
    clippy::arithmetic_side_effects,
    clippy::panic,
    clippy::panic_in_result_fn,
    clippy::unwrap_used,
    missing_docs,
    rust_2018_idioms,
    unused_lifetimes,
    unused_qualifications
)]

use alloy_consensus::SignableTransaction;
use alloy_network::TxSigner;
use alloy_signer::{Error, Result, Signer, UnsupportedSignerOperation};
use async_trait::async_trait;
use iqkms::{
    StdError,
    ethereum::{Address, B256, ChainId, Signature, SignerClient},
    tonic::transport::Endpoint,
};
use std::fmt;

/// An Alloy signer backed by one Ethereum address in iqkms.
///
/// Alloy prepares each signing digest locally. The server receives only the
/// address and digest, so these client-side checks cannot enforce server policy.
#[derive(Clone)]
pub struct IqkmsSigner {
    client: SignerClient,
    address: Address,
    chain_id: Option<ChainId>,
}

impl IqkmsSigner {
    /// Connect to iqkms and select a signing address. The first signature
    /// request checks that the server can sign for this address.
    pub async fn connect<D>(
        dst: D,
        address: Address,
        chain_id: Option<ChainId>,
    ) -> iqkms::Result<Self>
    where
        D: TryInto<Endpoint>,
        D::Error: Into<StdError>,
    {
        let client = SignerClient::connect(dst).await?;
        Ok(Self::new(client, address, chain_id))
    }

    /// Reuse an existing gRPC channel.
    ///
    /// A configured chain ID fills a missing transaction chain ID and must
    /// match an existing one. With `None`, the transaction must supply its own.
    /// EIP-712 takes its chain ID from the typed data domain.
    pub fn new(client: SignerClient, address: Address, chain_id: Option<ChainId>) -> Self {
        Self {
            client,
            address,
            chain_id,
        }
    }
}

impl fmt::Debug for IqkmsSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IqkmsSigner")
            .field("address", &self.address)
            .field("chain_id", &self.chain_id)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl Signer for IqkmsSigner {
    // Alloy's EIP-191 and EIP-712 methods already hash their respective
    // encodings. The client checks the recovered address against the request.
    async fn sign_hash(&self, hash: &B256) -> Result<Signature> {
        self.client
            .clone()
            .sign_digest(self.address, *hash)
            .await
            .map_err(Error::other)
    }

    fn address(&self) -> Address {
        self.address
    }

    fn chain_id(&self) -> Option<ChainId> {
        self.chain_id
    }

    fn set_chain_id(&mut self, chain_id: Option<ChainId>) {
        self.chain_id = chain_id;
    }
}

#[async_trait]
impl TxSigner<Signature> for IqkmsSigner {
    fn address(&self) -> Address {
        self.address
    }

    async fn sign_transaction(
        &self,
        tx: &mut dyn SignableTransaction<Signature>,
    ) -> Result<Signature> {
        let digest = transaction_digest(tx, self.chain_id)?;
        self.sign_hash(&digest).await
    }
}

/// Select the chain before Alloy computes the transaction signing hash.
fn transaction_digest(
    tx: &mut dyn SignableTransaction<Signature>,
    chain_id: Option<ChainId>,
) -> Result<B256> {
    if !(tx.is_legacy() || tx.is_eip1559()) {
        return Err(Error::UnsupportedOperation(
            UnsupportedSignerOperation::SignTransaction,
        ));
    }

    // A legacy transaction with no chain ID would use the pre-EIP-155
    // six-field encoding. Require a chain for both supported formats.
    match (tx.chain_id(), chain_id) {
        (Some(tx), Some(signer)) if tx != signer => {
            return Err(Error::TransactionChainIdMismatch { signer, tx });
        }
        (None, Some(id)) => tx.set_chain_id(id),
        (None, None) => return Err(Error::message("transaction requires a chain ID")),
        (Some(_), _) => {}
    }

    // EIP-155 includes (chain ID, 0, 0) in the legacy signing payload.
    // EIP-1559 includes the type byte and puts the chain ID first. Alloy
    // encodes the recovery parity as legacy v or typed yParity at assembly.
    Ok(tx.signature_hash())
}

#[cfg(test)]
mod tests {
    use super::transaction_digest;
    use alloy_consensus::{TxEip1559, TxEip2930, TxLegacy};
    use alloy_primitives::{U256, address, b256, hex};
    use alloy_signer::{Error, UnsupportedSignerOperation};

    #[test]
    fn legacy_fills_chain_before_hashing() {
        // Published signing example at https://eips.ethereum.org/EIPS/eip-155#example
        let mut tx = TxLegacy {
            nonce: 9,
            gas_price: 20_000_000_000,
            gas_limit: 21_000,
            to: address!("3535353535353535353535353535353535353535").into(),
            value: U256::from(1_000_000_000_000_000_000u64),
            ..Default::default()
        };

        assert!(transaction_digest(&mut tx, None).is_err());
        let expected = b256!("daf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53");
        assert_eq!(
            transaction_digest(&mut tx, Some(1)).expect("matching chain ID"),
            expected
        );
        assert_eq!(tx.chain_id, Some(1));
        assert_eq!(
            transaction_digest(&mut tx, None).expect("transaction chain ID"),
            expected
        );
    }

    #[test]
    fn dynamic_fee_signing_hash() {
        // Alloy's recover_signer_eip1559 fixture in crates/consensus/src/transaction/eip1559.rs.
        // The signing hash excludes the signature and differs from the transaction ID.
        let mut tx = TxEip1559 {
            chain_id: 1,
            nonce: 66,
            gas_limit: 44_386,
            max_fee_per_gas: 20_000_000_000,
            max_priority_fee_per_gas: 1_000_000_000,
            to: address!("6069a6c32cf691f5982febae4faf8a6f3ab2f0f6").into(),
            input: hex!(
                "a22cb465\
                 0000000000000000000000005eee75727d804a2b13038928d36f8b188945a57a\
                 0000000000000000000000000000000000000000000000000000000000000000"
            )
            .into(),
            ..Default::default()
        };

        assert!(matches!(
            transaction_digest(&mut tx, Some(10)),
            Err(Error::TransactionChainIdMismatch { signer: 10, tx: 1 })
        ));
        assert_eq!(tx.chain_id, 1);
        assert_eq!(
            transaction_digest(&mut tx, Some(1)).expect("matching chain ID"),
            b256!("0d5688ac3897124635b6cf1bc0e29d6dfebceebdc10a54d74f2ef8b56535b682")
        );
    }

    #[test]
    fn unsupported_transaction_type() {
        let mut tx = TxEip2930::default();
        assert!(matches!(
            transaction_digest(&mut tx, Some(1)),
            Err(Error::UnsupportedOperation(
                UnsupportedSignerOperation::SignTransaction
            ))
        ));
    }
}
