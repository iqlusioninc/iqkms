# `alloy-signer-iqkms`

![Apache 2.0][license-image]
![Rust Version][rustc-image]

Use an Ethereum key in iqkms through [Alloy]'s asynchronous `Signer` and
`TxSigner` traits. This adapter only signs. Your application supplies the
transaction fields and decides whether to broadcast the signed transaction.

**Experimental.** The gRPC service receives an address and a 32-byte digest.
It cannot inspect the original message, typed data, or transaction, or enforce
rules about their contents. Only use this adapter with test keys.

## Signing a transaction

Pass an existing client and signing address to `IqkmsSigner::new`, or use
`IqkmsSigner::connect` to open a channel. The client checks that the signature
recovers the requested address.

```rust
use alloy_consensus::{SignableTransaction, Signed, TxEip1559};
use alloy_network::TxSigner;
use alloy_signer_iqkms::IqkmsSigner;
use iqkms::ethereum::{Address, SignerClient};

async fn sign_mainnet(
    client: SignerClient,
    address: Address,
    mut tx: TxEip1559,
) -> alloy_signer::Result<Signed<TxEip1559>> {
    let signer = IqkmsSigner::new(client, address, Some(1));
    let signature = signer.sign_transaction(&mut tx).await?;
    Ok(tx.into_signed(signature))
}
```

The adapter accepts [EIP-155] legacy and [EIP-1559] transactions. The signer's
chain ID fills a missing legacy chain ID. A mismatch returns an error before
any RPC. Passing `None` leaves chain selection to the transaction. The adapter
rejects legacy transactions without a chain ID and all other transaction types.

## Signing messages

Import `alloy_signer::Signer` for `sign_message` ([EIP-191]), `sign_typed_data`
([EIP-712]), and `sign_hash` (an already prepared digest). The configured
transaction chain ID has no effect on these operations. Include any required
chain ID in the EIP-712 domain.

## Minimum Supported Rust Version

This crate requires Rust 1.94.1 or later.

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

[license-image]: https://img.shields.io/badge/license-Apache2.0-blue.svg
[rustc-image]: https://img.shields.io/badge/rustc-1.94.1+-blue.svg

[//]: # (links)

[Alloy]: https://github.com/alloy-rs/alloy
[EIP-155]: https://eips.ethereum.org/EIPS/eip-155
[EIP-1559]: https://eips.ethereum.org/EIPS/eip-1559
[EIP-191]: https://eips.ethereum.org/EIPS/eip-191
[EIP-712]: https://eips.ethereum.org/EIPS/eip-712
[CODE_OF_CONDUCT.md]: https://github.com/iqlusioninc/iqkms/blob/main/CODE_OF_CONDUCT.md
[CONTRIBUTING.md]: https://github.com/iqlusioninc/iqkms/blob/main/CONTRIBUTING.md
