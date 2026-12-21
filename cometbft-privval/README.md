# cometbft-privval

Remote validator messages and Ed25519 signing for CometBFT v0.38. The initial
compatibility target is [Go CometBFT v0.38.27][go], used by Gaia v29.2.1.
The same crate can sit behind a blocking tmkms connection or a Tokio task.

**Test keys only.** This crate is stateless. It checks individual requests
and signatures. Two conflicting requests can each be valid in isolation.
A validator needs a durable signing journal and exclusive access to its key.

## Using the codec

1. Bind a `Validator` to one configured chain ID and Ed25519 consensus
   public key. Keep the peer identity used by SecretConnection separate.
2. Read a `cometbft_privval::Message` with `cometbft-p2p` and pass it to
   `Validator::prepare`. For a buffer containing one complete length-delimited
   record, use `Validator::decode` instead. The Go socket endpoint limits
   protobuf bodies to 10 KiB. Bound the transport before allocating buffers.
3. Return an `Action::Reply` directly for ping and public key requests.
   For `Action::Sign`, consult the journal for this chain and key. Its
   position consists of height, round, and step. Compare the exact signed
   statements and handle retries before authorizing a new signature.
4. After durably reserving a decision, call `SignRequest::sign` with a
   synchronous Ed25519 signer. An async or hardware provider can instead
   sign `sign_bytes()` and any `extension_sign_bytes()` independently,
   then pass the signatures to `finish`. Both paths verify the signatures
   with the configured public key before constructing the response.
5. Persist the completed response before calling `write_msg`. This transport
   adds the outer length prefix. Each signed statement already contains its
   own length prefix.

The [Go file signer][filepv] signs an extension on every non-nil precommit,
including an empty extension. The extension can change while the primary vote
stays the same. On a timestamp-only retry the journal needs to recover the
original timestamp and primary signature. The codec does not implement
that recovery, determine ownership of a height, or connect to a node.

## Wire compatibility

The standard `Message` comes from `tendermint_proto::v0_38::privval`.
`Validator` accepts ping, public key, vote, and proposal requests. The
`canonical` module also exposes the wire encoders for existing signers
such as tmkms that manage their own keys, providers, and signing state.

The optional `celestia` feature adds a separate envelope. It reuses all
eight standard v0.38 payloads and adds Celestia's raw request and response
at tags 9 and 10. The caller must authorize raw signing separately.
Enabling the feature leaves `Validator`'s operations unchanged. Run
`cargo test --locked -p cometbft-privval --all-features` to exercise both
envelopes and the Celestia signing vector.

Run `cargo test --locked -p cometbft-privval`. The [fixtures] were generated
with Go CometBFT v0.38.27 using `protoio.MarshalDelimited` for both envelopes,
`types.ProposalSignBytes`, `types.VoteSignBytes`, and
`types.VoteExtensionSignBytes` for the signed statements, and Go's
`crypto/ed25519` for signatures. All byte strings are hex. The signing key
is the public test seed from [RFC 8032 section 7.1, test 1][rfc].

The vectors use chain `iqkms-test-1`, height 4294967297, round 2, validator
index 7, and Unix time 1700000000 plus 123456789 nanoseconds. The proposal
has POL round -1. The block hash is 32 copies of 0x11. Its part set has
three parts and a root of 32 copies of 0x22. The prevote is nil. The two
precommits differ only in their extensions, 0x00ff42 and the empty string.
The Rust tests compare every canonical byte string and the complete signed
response with the Go output.

[go]: https://github.com/cometbft/cometbft/tree/v0.38.27
[filepv]: https://github.com/cometbft/cometbft/blob/v0.38.27/privval/file.go
[fixtures]: tests/cometbft-v0.38.27.json
[rfc]: https://www.rfc-editor.org/rfc/rfc8032#section-7.1
