//! SecretConnection protobuf messages and framing helpers.

pub(crate) use tendermint_proto::v0_38::{crypto, p2p};

/// Decode the total length of a length-delimited Protobuf or other LEB128-prefixed message,
/// including the length of the length prefix itself (which is variable-sized).
pub(crate) fn decode_length_delimiter_inclusive(frame: &[u8]) -> crate::Result<usize> {
    // TODO(tarcieri): would this fail on non-canonical LEB128, e.g. with leading zeros?
    let len = prost::decode_length_delimiter(frame)?;
    let length_delimiter_len = prost::length_delimiter_len(len);
    length_delimiter_len
        .checked_add(len)
        .ok_or_else(|| decode_error("length overflow").into())
}

/// Keep producing the same error type for our hand-written message decoder
/// and field validation. Prost 0.14.2 deprecated its only general constructor.
#[allow(deprecated)]
pub(crate) fn decode_error(reason: &'static str) -> prost::DecodeError {
    prost::DecodeError::new(reason)
}
