//! Exercise the actual client, HTTP/2, protobuf service, Tower buffer, and
//! software keyring over an in-memory transport. No running daemon is needed.

use alloy_consensus::{SignableTransaction, Signed, TxEip1559, TxLegacy};
use alloy_network::TxSigner;
use alloy_primitives::{Address, U256, address, b256, hex, keccak256};
use alloy_signer::Signer;
use alloy_signer_iqkms::IqkmsSigner;
use alloy_sol_types::{eip712_domain, sol};
use hyper_util::rt::TokioIo;
use iqkms::{
    ErrorCode, StdError,
    ethereum::SignerClient,
    proto::ethereum::{SignDigestRequest, signer_client::SignerClient as WireClient},
    tonic::transport::{Channel, Endpoint, Server},
};
use signing::{SigningService, signature::ecdsa::secp256k1::SigningKey};
use std::{future::ready, io, time::Duration};
use tower::{ServiceBuilder, service_fn};

// Public example key and sender from https://eips.ethereum.org/EIPS/eip-155#example
const SENDER: Address = address!("9d8a62f656a8d1615c1294fd71e9cfb3e4855a4f");

async fn channel() -> Result<Channel, StdError> {
    let mut keys = SigningService::new();
    keys.add_secp256k1(SigningKey::from_bytes(&[0x46; 32])?)?;
    let buffered = ServiceBuilder::new().buffer(10).service(keys);
    let signer = ethereum::SignerServer::new(ethereum::SignerService::new(buffered));

    let (client, server) = tokio::io::duplex(8192);
    let incoming = tokio_stream::once(Ok::<_, io::Error>(server));
    tokio::spawn(
        Server::builder()
            .add_service(signer)
            .serve_with_incoming(incoming),
    );

    let mut client = Some(client);
    let endpoint = Endpoint::from_static("http://iqkms.test").timeout(Duration::from_secs(5));
    let channel = endpoint
        .connect_with_connector(service_fn(move |_| {
            ready(
                client
                    .take()
                    .map(TokioIo::new)
                    .ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected)),
            )
        }))
        .await?;
    Ok(channel)
}

async fn signer() -> Result<IqkmsSigner, StdError> {
    let client = WireClient::new(channel().await?);
    Ok(IqkmsSigner::new(client.into(), SENDER, Some(1)))
}

#[tokio::test]
async fn legacy_transaction_and_both_digest_rpcs() -> Result<(), StdError> {
    let mut client = SignerClient::from(WireClient::new(channel().await?));
    let signer = IqkmsSigner::new(client.clone(), SENDER, Some(1));
    let mut tx = TxLegacy {
        nonce: 9,
        gas_price: 20_000_000_000,
        gas_limit: 21_000,
        to: address!("3535353535353535353535353535353535353535").into(),
        value: U256::from(1_000_000_000_000_000_000u64),
        ..Default::default()
    };

    // The legacy RPC packs the chain ID into v. The Alloy adapter obtains
    // parity from SignDigest and lets the transaction encoder pack it once.
    let hash = b256!("daf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53");
    let sig = signer.sign_transaction(&mut tx).await?;
    assert_eq!(tx.signature_hash(), hash);
    assert_eq!(sig, client.sign_digest_with_eip155(SENDER, hash, 1).await?);
    let mut bytes = Vec::new();
    tx.into_signed(sig).rlp_encode(&mut bytes);
    assert_eq!(
        bytes,
        hex!(
            "f86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025"
            "a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276"
            "a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83"
        )
    );
    Ok(())
}

#[tokio::test]
async fn dynamic_fee_envelope_round_trip() -> Result<(), StdError> {
    let signer = signer().await?;
    let mut tx = TxEip1559 {
        chain_id: 1,
        nonce: 42,
        gas_limit: 21_000,
        max_fee_per_gas: 20_000_000_000,
        max_priority_fee_per_gas: 1_000_000_000,
        to: Address::ZERO.into(),
        ..Default::default()
    };
    let signature = signer.sign_transaction(&mut tx).await?;
    let mut bytes = Vec::new();
    tx.clone().into_signed(signature).eip2718_encode(&mut bytes);
    assert_eq!(bytes[0], 2);
    let mut input = bytes.as_slice();
    let signed = Signed::<TxEip1559>::eip2718_decode(&mut input)?;
    assert!(input.is_empty());
    assert_eq!(signed.tx(), &tx);
    assert_eq!(
        signed
            .signature()
            .recover_address_from_prehash(&tx.signature_hash())?,
        SENDER
    );
    Ok(())
}

#[tokio::test]
async fn personal_messages_count_bytes() -> Result<(), StdError> {
    let signer = signer().await?;
    // EIP-191 version 0x45 prefixes the decimal byte length. The second
    // message is one Unicode character encoded as three UTF-8 bytes.
    for (message, length) in [(b"".as_slice(), b'0'), (b"\xe2\x99\xab".as_slice(), b'3')] {
        let mut preimage = b"\x19Ethereum Signed Message:\n".to_vec();
        preimage.push(length);
        preimage.extend_from_slice(message);
        let sig = signer.sign_message(message).await?;
        assert_eq!(
            sig.recover_address_from_prehash(&keccak256(preimage))?,
            SENDER
        );
    }
    Ok(())
}

#[tokio::test]
async fn typed_mail() -> Result<(), StdError> {
    // https://github.com/ethereum/EIPs/blob/master/assets/eip-712/Example.js
    sol! {
        struct Person { string name; address wallet; }
        struct Mail { Person from; Person to; string contents; }
    }
    let domain = eip712_domain! {
        name: "Ether Mail",
        version: "1",
        chain_id: 1,
        verifying_contract: address!("cccccccccccccccccccccccccccccccccccccccc"),
    };
    let mail = Mail {
        from: Person {
            name: "Cow".into(),
            wallet: address!("cd2a3d9f938e13cd947ec05abc7fe734df8dd826"),
        },
        to: Person {
            name: "Bob".into(),
            wallet: address!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
        },
        contents: "Hello, Bob!".into(),
    };
    let hash = b256!("be609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2");
    let sig = signer().await?.sign_typed_data(&mail, &domain).await?;
    assert_eq!(sig.recover_address_from_prehash(&hash)?, SENDER);
    Ok(())
}

#[tokio::test]
async fn rpc_errors_leave_the_signer_available() -> Result<(), StdError> {
    let mut raw = WireClient::new(channel().await?);
    let bad = raw
        .sign_digest(SignDigestRequest {
            address: SENDER.to_string(),
            digest: vec![0; 31],
        })
        .await
        .expect_err("short digest");
    assert_eq!(bad.code(), ErrorCode::InvalidArgument);

    let mut client = SignerClient::from(raw);
    let digest = keccak256(b"test");
    let missing = client
        .sign_digest(Address::ZERO, digest)
        .await
        .expect_err("unknown key");
    assert_eq!(missing.code(), ErrorCode::NotFound);
    client.sign_digest(SENDER, digest).await?;
    Ok(())
}
