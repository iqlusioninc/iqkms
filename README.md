# ![iqkms](https://raw.githubusercontent.com/iqlusioninc/iqkms/main/.img/iqkms.svg)

Experimental Rust key management service with a gRPC API.

## Status

The [daemon](iqkmsd) starts with an empty keyring. It has no key provisioning,
request authorization, or hardware backend. Use test keys only.

For a working example, run `cargo test -p alloy-signer-iqkms --test ethereum`
with Rust 1.94.1 or later and `protoc` installed. The [integration tests](alloy-signer-iqkms/tests/ethereum.rs)
register a public example key and run the client and server in memory.

## Features

- [ ] CometBFT
  - [x] [Validator message encoding and Ed25519 signing](cometbft-privval)
  - [ ] Remote validator sessions and durable double-signing protection
- [ ] Cosmos
  - [ ] Cosmos SDK-compatible transaction signatures
- [x] Ethereum digest signing over gRPC
  - [x] [Alloy](alloy-signer-iqkms) personal messages (EIP-191) and typed data (EIP-712)
  - [x] Protected legacy (EIP-155) and dynamic fee (EIP-1559) transactions

Alloy constructs the signing hash on the client. The server sees an address
and digest and cannot enforce rules about the original transaction or message.

## Relationship to Tendermint KMS (a.k.a. tmkms)

Tendermint KMS (tmkms) is another KMS service developed by iqlusion, aimed specifically at
CometBFT/Tendermint applications.

We recommend all current users of Tendermint KMS continue to do so. While we aim for *iqkms* to
eventually be able to function as a gRPC-native alternative to Tendermint KMS, it will be quite some
time before it has the necessary functionality to do so.

We have no plans to retire Tendermint KMS and will continue supporting it indefinitely.

## License

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

<https://www.apache.org/licenses/LICENSE-2.0>

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.

## Contributing

Please open or discuss on an issue to discuss any potential changes you'd like
to make prior to opening a PR.

Please read [CODE_OF_CONDUCT.md] and [CONTRIBUTING.md] for more information.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
licensed as above, without any additional terms or conditions.

[//]: # (links)

[CODE_OF_CONDUCT.md]: https://github.com/iqlusioninc/iqkms/blob/main/CODE_OF_CONDUCT.md
[CONTRIBUTING.md]: https://github.com/iqlusioninc/iqkms/blob/main/CONTRIBUTING.md
