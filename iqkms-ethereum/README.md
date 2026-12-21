# `iqkms-ethereum`: Ethereum signing service

[![crate][crate-image]][crate-link]
[![Docs][docs-image]][docs-link]
[![Build Status][build-image]][build-link]
![Apache 2.0][license-image]
![Rust Version][rustc-image]

gRPC service for computing Ethereum signatures using keys stored in *iqkms*.

[Documentation][docs-link]

## Signing digests

Both RPCs accept a 32-byte digest and an Ethereum address with the `0x`
prefix. Mixed-case addresses must pass the EIP-55 checksum. Addresses written
entirely in lowercase or uppercase hex are accepted without a checksum.

`SignDigest` returns `r` and `s` as 32-byte big-endian integers and `v` as
27 or 28. `SignEip155` uses `v = 2 * chain_id + 35 + parity` for protected
legacy transactions. It rejects a chain ID if either possible value of
`v` would overflow the protobuf `uint64` field.

The caller must include the chain ID in the [EIP-155 signing
preimage](https://eips.ethereum.org/EIPS/eip-155#specification) before
hashing. The service receives only the digest and cannot check the
transaction fields or enforce a policy over them.

## Status

iqkms is currently in an early stage of development and is not ready to use.

Please check back later.

## Minimum Supported Rust Version

This crate requires **Rust 1.88** at a minimum.

We may change the MSRV in the future, but it will be accompanied by a minor
version bump.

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

[//]: # (badges)

[crate-image]: https://img.shields.io/crates/v/iqkms-ethereum?logo=rust
[crate-link]: https://crates.io/crates/iqkms-ethereum
[docs-image]: https://docs.rs/iqkms-ethereum/badge.svg
[docs-link]: https://docs.rs/iqkms-ethereum/
[build-image]: https://github.com/iqlusioninc/iqkms/actions/workflows/ethereum.yml/badge.svg
[build-link]: https://github.com/iqlusioninc/iqkms/actions/workflows/ethereum.yml
[license-image]: https://img.shields.io/badge/license-Apache2.0-blue.svg
[rustc-image]: https://img.shields.io/badge/rustc-1.88+-blue.svg

[//]: # (links)

[YubiHSM2]: https://developers.yubico.com/YubiHSM2/
[CODE_OF_CONDUCT.md]: https://github.com/iqlusioninc/iqkms/blob/main/CODE_OF_CONDUCT.md
[CONTRIBUTING.md]: https://github.com/iqlusioninc/iqkms/blob/main/CONTRIBUTING.md
