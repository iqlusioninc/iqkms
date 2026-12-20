# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

- Replace the experimental `ethers-iqkms` adapter with an asynchronous Alloy signer.
- Support EIP-191 messages, EIP-712 typed data, EIP-155 legacy transactions,
  and EIP-1559 transactions over the existing digest RPC.
