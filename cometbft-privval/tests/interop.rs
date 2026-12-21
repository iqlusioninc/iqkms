//! End-to-end wire compatibility with the Go CometBFT v0.38.27 fixtures.

use cometbft_privval::{Action, Error, MAX_MESSAGE_SIZE, Message, SignRequest, Step, Validator};
use ed25519_dalek::{Signature, Signer, SigningKey};
use hex_literal::hex;
use prost::Message as _;
use serde::Deserialize;
use tendermint_proto::v0_38::{
    privval::{self, message::Sum},
    types::{CanonicalVote, Proposal, SignedMsgType, Vote},
};

const CHAIN: &str = "iqkms-test-1";

// Public test vector 1 from RFC 8032 section 7.1.
fn signer() -> SigningKey {
    SigningKey::from_bytes(&hex!(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
    ))
}

fn validator() -> Validator {
    Validator::new(CHAIN, signer().verifying_key()).unwrap()
}

#[derive(Deserialize)]
struct Vector {
    name: String,
    request: String,
    sign_bytes: String,
    signature: String,
    extension_sign_bytes: String,
    extension_signature: String,
    response: String,
}

fn vectors() -> Vec<Vector> {
    serde_json::from_str(include_str!("cometbft-v0.38.27.json")).unwrap()
}

fn record(name: &str) -> Vec<u8> {
    let v = vectors().into_iter().find(|v| v.name == name).unwrap();
    hex::decode(v.request).unwrap()
}

fn signing(action: Action) -> SignRequest {
    let Action::Sign(request) = action else {
        panic!("expected a signing request")
    };
    request
}

#[test]
fn go_messages_and_signatures_match_byte_for_byte() {
    let validator = validator();
    let vectors = vectors();
    assert_eq!(vectors.len(), 6);
    for v in vectors {
        let input = hex::decode(v.request).unwrap();
        let expected = hex::decode(v.response).unwrap();
        let reply = match validator.decode(&input).unwrap() {
            Action::Reply(reply) => {
                assert!(matches!(v.name.as_str(), "ping" | "pubkey"));
                reply
            }
            Action::Sign(request) => {
                let position = request.position();
                assert_eq!(position.height, 4_294_967_297);
                assert_eq!(position.round, 2);
                let step = match v.name.as_str() {
                    "proposal" => Step::Proposal,
                    "nil_prevote" => Step::Prevote,
                    "precommit" | "empty_precommit" => Step::Precommit,
                    _ => panic!("unexpected fixture"),
                };
                assert_eq!(position.step, step);
                assert_eq!(hex::encode(request.sign_bytes()), v.sign_bytes);
                assert_eq!(
                    hex::encode(request.extension_sign_bytes().unwrap_or_default()),
                    v.extension_sign_bytes
                );

                // A provider can sign asynchronously or return saved signatures.
                // Drive that interface with the independent Go signatures.
                let sig =
                    |value: &str| Signature::from_slice(&hex::decode(value).unwrap()).unwrap();
                let extension =
                    (!v.extension_signature.is_empty()).then(|| sig(&v.extension_signature));
                let external = request.finish(sig(&v.signature), extension).unwrap();
                assert_eq!(external.encode_length_delimited_to_vec(), expected);

                // Exercise the decoded-message entry point used by cometbft-p2p.
                let msg = Message::decode_length_delimited(input.as_slice()).unwrap();
                signing(validator.prepare(msg).unwrap())
                    .sign(&signer())
                    .unwrap()
            }
        };
        assert_eq!(
            reply.encode_length_delimited_to_vec(),
            expected,
            "{}",
            v.name
        );
    }
}

// Mutate a decoded fixture using the generated schema on the test side.
// Consumers can use the generated v0.38 Message directly.
fn edit(name: &str, change: impl FnOnce(&mut Sum)) -> Vec<u8> {
    let mut msg = privval::Message::decode_length_delimited(record(name).as_slice()).unwrap();
    change(msg.sum.as_mut().unwrap());
    msg.encode_length_delimited_to_vec()
}

fn vote(change: impl FnOnce(&mut Vote)) -> Result<Action, Error> {
    let input = edit("precommit", |sum| {
        let Sum::SignVoteRequest(req) = sum else {
            panic!("vote")
        };
        change(req.vote.as_mut().unwrap());
    });
    validator().decode(&input)
}

fn proposal(change: impl FnOnce(&mut Proposal)) -> Result<Action, Error> {
    let input = edit("proposal", |sum| {
        let Sum::SignProposalRequest(req) = sum else {
            panic!("proposal")
        };
        change(req.proposal.as_mut().unwrap());
    });
    validator().decode(&input)
}

#[test]
fn exact_record_and_message_direction() {
    let mut input = record("ping");
    assert!(validator().decode(&input[..2]).is_err());
    input.extend(record("pubkey"));
    assert!(matches!(
        validator().decode(&input),
        Err(Error::MessageSize)
    ));
    assert!(matches!(validator().decode(&[0]), Err(Error::Request)));
    for v in vectors() {
        let reply = hex::decode(v.response).unwrap();
        assert!(matches!(validator().decode(&reply), Err(Error::Request)));
    }
}

#[test]
fn bind_the_expected_chain_and_consensus_key() {
    let other = Validator::new("other", signer().verifying_key()).unwrap();
    for name in ["pubkey", "proposal", "precommit"] {
        assert!(matches!(other.decode(&record(name)), Err(Error::ChainId)));
    }
    assert!(matches!(
        vote(|v| v.validator_address.fill(1)),
        Err(Error::Validator)
    ));
    assert!(matches!(
        vote(|v| v.validator_index = -1),
        Err(Error::Validator)
    ));
    let wrong_key = SigningKey::from_bytes(&[0x42; 32]);
    let request = signing(proposal(|_| {}).unwrap());
    assert!(matches!(request.sign(&wrong_key), Err(Error::Signature)));
}

#[test]
fn reject_invalid_positions_and_timestamps() {
    assert!(matches!(vote(|v| v.r#type = 32), Err(Error::Position)));
    assert!(matches!(vote(|v| v.height = 0), Err(Error::Position)));
    assert!(matches!(vote(|v| v.round = -1), Err(Error::Position)));
    assert!(matches!(proposal(|p| p.r#type = 2), Err(Error::Position)));
    assert!(matches!(
        proposal(|p| p.pol_round = p.round),
        Err(Error::Position)
    ));
    assert!(matches!(
        proposal(|p| p.pol_round = -2),
        Err(Error::Position)
    ));
    assert!(proposal(|p| p.pol_round = 0).is_ok());
    assert!(matches!(
        proposal(|p| p.timestamp = None),
        Err(Error::Timestamp)
    ));
    assert!(matches!(
        vote(|v| v.timestamp.as_mut().unwrap().nanos = 1_000_000_000),
        Err(Error::Timestamp)
    ));
}

#[test]
fn distinguish_absent_nil_and_partial_blocks() {
    assert!(matches!(
        proposal(|p| p.block_id = None),
        Err(Error::BlockId)
    ));
    assert!(matches!(
        vote(|v| v.block_id.as_mut().unwrap().hash.clear()),
        Err(Error::BlockId)
    ));
    assert!(matches!(
        vote(|v| v.block_id.as_mut().unwrap().part_set_header = None),
        Err(Error::BlockId)
    ));
    let nil = signing(
        vote(|v| {
            v.block_id = None;
            v.extension.clear();
        })
        .unwrap(),
    );
    let canonical = CanonicalVote::decode_length_delimited(nil.sign_bytes()).unwrap();
    assert!(canonical.block_id.is_none());
    assert!(nil.extension_sign_bytes().is_none());
    assert!(matches!(vote(|v| v.block_id = None), Err(Error::Extension)));
    assert!(matches!(
        vote(|v| v.r#type = SignedMsgType::Prevote as i32),
        Err(Error::Extension)
    ));
}

#[test]
fn extensions_are_a_separate_statement() {
    let a = signing(validator().decode(&record("precommit")).unwrap());
    let b = signing(validator().decode(&record("empty_precommit")).unwrap());
    assert_eq!(a.sign_bytes(), b.sign_bytes());
    assert_ne!(a.extension_sign_bytes(), b.extension_sign_bytes());
    let primary = signer().sign(a.sign_bytes());
    let extension = signer().sign(a.extension_sign_bytes().unwrap());
    assert!(matches!(a.finish(primary, None), Err(Error::Extension)));
    assert!(matches!(
        b.finish(primary, Some(extension)),
        Err(Error::Signature)
    ));
}

#[test]
fn unsigned_metadata_and_old_signatures_do_not_change_the_vote() {
    let original = signing(vote(|_| {}).unwrap());
    let retry = signing(
        vote(|v| {
            v.validator_index += 1;
            v.signature = vec![1; 64];
            v.extension_signature = vec![2; 64];
        })
        .unwrap(),
    );
    assert_eq!(original.sign_bytes(), retry.sign_bytes());
    let reply = retry.sign(&signer()).unwrap().encode_to_vec();
    let decoded = privval::Message::decode(reply.as_slice()).unwrap();
    let Some(Sum::SignedVoteResponse(response)) = decoded.sum else {
        panic!("vote")
    };
    let signed = response.vote.unwrap();
    assert_eq!(signed.validator_index, 8);
    assert_eq!(
        signed.signature,
        signer().sign(original.sign_bytes()).to_bytes()
    );
    assert_eq!(
        signed.extension_signature,
        signer()
            .sign(original.extension_sign_bytes().unwrap())
            .to_bytes()
    );
}

#[test]
fn account_for_both_signatures_in_the_response_limit() {
    // The unsigned request fits in the Go socket limit, the reply does not.
    let bytes = edit("precommit", |sum| {
        let Sum::SignVoteRequest(req) = sum else {
            panic!("vote")
        };
        req.vote.as_mut().unwrap().extension = vec![0; MAX_MESSAGE_SIZE - 200];
    });
    assert!(bytes.len() < MAX_MESSAGE_SIZE);
    assert!(matches!(
        validator().decode(&bytes),
        Err(Error::MessageSize)
    ));
}

#[cfg(feature = "celestia")]
mod celestia {
    use super::{signer, vectors};
    use cometbft_privval::{
        Error, Validator,
        celestia::{Message, SignRawBytesRequest, SignedRawBytesResponse, Sum},
    };
    use ed25519_dalek::Signer as _;
    use hex_literal::hex;
    use prost::Message as _;

    #[test]
    fn standard_envelopes_preserve_vote_extensions() {
        for v in vectors() {
            let input = hex::decode(v.request).unwrap();
            let output = hex::decode(v.response).unwrap();
            let request = Message::decode_length_delimited(input.as_slice()).unwrap();
            let response = Message::decode_length_delimited(output.as_slice()).unwrap();
            assert_eq!(
                request.encode_length_delimited_to_vec(),
                input,
                "{}",
                v.name
            );
            assert_eq!(
                response.encode_length_delimited_to_vec(),
                output,
                "{}",
                v.name
            );

            // Tags 9 and 10 inside Vote must retain their original meanings
            // even though the extended RPC envelope also uses those numbers.
            if matches!(v.name.as_str(), "precommit" | "empty_precommit") {
                let Some(Sum::SignVoteRequest(req)) = request.sum else {
                    panic!("vote request")
                };
                let Some(Sum::SignedVoteResponse(res)) = response.sum else {
                    panic!("vote response")
                };
                let vote = req.vote.unwrap();
                let signed = res.vote.unwrap();
                assert_eq!(vote.extension.is_empty(), v.name == "empty_precommit");
                assert_eq!(signed.extension, vote.extension);
                assert_eq!(
                    hex::encode(signed.extension_signature),
                    v.extension_signature
                );
            }
        }
    }

    fn raw_request() -> SignRawBytesRequest {
        SignRawBytesRequest {
            chain_id: "c".into(),
            raw_bytes: vec![0xaa, 0xbb],
            unique_id: "id".into(),
        }
    }

    #[test]
    fn domain_separated_raw_signing_vector() {
        // Tag 9 wraps the 11-byte inner request. Only the inner length
        // delimiter and payload follow the domain prefix in the sign bytes.
        let wire = hex!("0d 4a 0b 0a0163 1202aabb 1a026964");
        let request = Message::decode_length_delimited(wire.as_slice()).unwrap();
        assert_eq!(request.encode_length_delimited_to_vec(), wire);
        let Some(Sum::SignRawBytesRequest(raw)) = request.sum else {
            panic!("raw request")
        };
        assert_eq!(raw, raw_request());
        let bytes = raw.sign_bytes("c").unwrap();
        assert_eq!(
            bytes,
            b"COMET::RAW_BYTES::SIGN\x0b\x0a\x01c\x12\x02\xaa\xbb\x1a\x02id"
        );

        // OpenSSL Ed25519 with the same RFC 8032 test seed as the Go vectors.
        // Tag 10 wraps a response with the 64-byte signature in field 1.
        let expected = hex!(
            "44 52 42 0a 40"
            "28447578ecb50f6c595a89f764edff297adbd9142653560f61d2de1fbf01d83c"
            "d00874fec6c034932ff0e9b09d38085f2e4761f42a8c6bf41c722f6b4618f60f"
        );
        let response = Message {
            sum: Some(Sum::SignedRawBytesResponse(SignedRawBytesResponse {
                signature: signer().sign(&bytes).to_bytes().to_vec(),
                error: None,
            })),
        };
        assert_eq!(response.encode_length_delimited_to_vec(), expected);
        assert_eq!(
            Message::decode_length_delimited(expected.as_slice()).unwrap(),
            response
        );

        // Enabling the codec must leave consensus-only dispatch unchanged,
        // even when the validator and the raw request use the same chain.
        let validator = Validator::new("c", signer().verifying_key()).unwrap();
        assert!(matches!(validator.decode(&wire), Err(Error::Request)));
        assert!(matches!(validator.decode(&expected), Err(Error::Request)));
    }

    #[test]
    fn raw_requests_require_chain_payload_and_operation() {
        let mut request = raw_request();
        assert!(matches!(request.sign_bytes("other"), Err(Error::ChainId)));
        request.chain_id.clear();
        assert!(matches!(request.sign_bytes(""), Err(Error::ChainId)));

        let mut request = raw_request();
        request.raw_bytes.clear();
        assert!(matches!(request.sign_bytes("c"), Err(Error::Request)));

        let mut request = raw_request();
        request.unique_id.clear();
        assert!(matches!(request.sign_bytes("c"), Err(Error::Request)));
    }
}
