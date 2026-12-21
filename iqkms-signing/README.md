# `iqkms-signing`: Signing Service

[![crate][crate-image]][crate-link]
[![Docs][docs-image]][docs-link]
[![Build Status][build-image]][build-link]
![Apache 2.0][license-image]
![Rust Version][rustc-image]

Signing service and keyring manager for producing digital signatures using
keys stored in *iqkms*.

[Documentation][docs-link]

## About

Register an explicit secp256k1 signer with `SigningService::add_secp256k1`
when the `ethereum` feature is enabled. The service starts empty and
rejects duplicate addresses without replacing the first signer.

## Status

iqkms is currently in an early stage of development and is not ready to use.

Please check back later.

## Minimum Supported Rust Version

This crate requires **Rust 1.85** at a minimum.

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

[crate-image]: https://img.shields.io/crates/v/iqkms-signing?logo=rust
[crate-link]: https://crates.io/crates/iqkms-signing
[docs-image]: https://docs.rs/iqkms-signing/badge.svg
[docs-link]: https://docs.rs/iqkms-signing/
[build-image]: https://github.com/iqlusioninc/iqkms/actions/workflows/signing.yml/badge.svg
[build-link]: https://github.com/iqlusioninc/iqkms/actions/workflows/signing.yml
[license-image]: https://img.shields.io/badge/license-Apache2.0-blue.svg
[rustc-image]: https://img.shields.io/badge/rustc-1.85+-blue.svg

[//]: # (links)

[YubiHSM2]: https://developers.yubico.com/YubiHSM2/
[CODE_OF_CONDUCT.md]: https://github.com/iqlusioninc/iqkms/blob/main/CODE_OF_CONDUCT.md
[CONTRIBUTING.md]: https://github.com/iqlusioninc/iqkms/blob/main/CONTRIBUTING.md
