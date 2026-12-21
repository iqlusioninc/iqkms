//! Canonicalization adapted from [tmkms](https://github.com/iqlusioninc/tmkms/blob/8178cb94b9940cb6cd033e1a3ff32b9c88cc9cb7/src/privval.rs).
//!
//! Follow the [Go canonical types](https://github.com/cometbft/cometbft/blob/v0.38.27/types/canonical.go)
//! and encode each signed statement as a separate length-delimited protobuf.
//!
//! These functions are the wire-level adapter for callers that already check
//! their chain, key, and signing state, including tmkms. They serialize the
//! supplied fields, without authorizing a signature. Use [`Validator::prepare`]
//! to validate a remote request before handing it to a signing journal.

use crate::{Error, Position, SignRequest, Step, Validator, signing::Body};
use prost::Message as _;
use tendermint_proto::{
    google::protobuf::Timestamp,
    v0_38::types::{
        BlockId, CanonicalBlockId, CanonicalPartSetHeader, CanonicalProposal, CanonicalVote,
        CanonicalVoteExtension, Proposal, SignedMsgType, Vote,
    },
};

impl Validator {
    pub(super) fn proposal(&self, proposal: Proposal) -> Result<SignRequest, Error> {
        // A proof of lock must come from an earlier round. The signed
        // sentinel -1 denotes the absence of a proof of lock.
        if proposal.r#type != SignedMsgType::Proposal as i32
            || proposal.pol_round < -1
            || proposal.pol_round >= proposal.round
        {
            return Err(Error::Position);
        }
        let position = position(proposal.height, proposal.round, Step::Proposal)?;
        timestamp(proposal.timestamp)?;
        let canonical = canonical_proposal(&self.chain_id, &proposal)?;
        if canonical.block_id.is_none() {
            return Err(Error::BlockId);
        }
        let bytes = canonical.encode_length_delimited_to_vec();
        SignRequest::new(self.key, position, bytes, None, Body::Proposal(proposal))
    }

    pub(super) fn vote(&self, vote: Vote) -> Result<SignRequest, Error> {
        // The RPC contains the validator's identity and index, but the vote
        // signature does not cover them. Check them before projecting the vote.
        if vote.validator_address != self.address || vote.validator_index < 0 {
            return Err(Error::Validator);
        }
        let step = match vote.r#type() {
            SignedMsgType::Prevote => Step::Prevote,
            SignedMsgType::Precommit => Step::Precommit,
            _ => return Err(Error::Position),
        };
        let position = position(vote.height, vote.round, step)?;
        timestamp(vote.timestamp)?;
        let bytes = vote_sign_bytes(&self.chain_id, &vote)?;
        let extension = vote_extension_sign_bytes(&self.chain_id, &vote)?;
        SignRequest::new(self.key, position, bytes, extension, Body::Vote(vote))
    }
}

/// Project a v0.38 proposal into the bytes signed by a validator.
///
/// The projection also supports the historical nil-block encoding used by
/// tmkms fixtures. [`Validator`] requires a complete block before signing.
pub fn proposal_sign_bytes(chain_id: &str, proposal: &Proposal) -> Result<Vec<u8>, Error> {
    Ok(canonical_proposal(chain_id, proposal)?.encode_length_delimited_to_vec())
}

fn canonical_proposal(chain_id: &str, proposal: &Proposal) -> Result<CanonicalProposal, Error> {
    if proposal.r#type != SignedMsgType::Proposal as i32 {
        return Err(Error::Position);
    }
    // The canonical round is sfixed64. POL round is an int64 varint,
    // so preserving the sign of -1 is essential to the signed bytes.
    Ok(CanonicalProposal {
        r#type: proposal.r#type,
        height: proposal.height,
        round: proposal.round.into(),
        pol_round: proposal.pol_round.into(),
        block_id: block_id(proposal.block_id.as_ref())?,
        timestamp: proposal.timestamp,
        chain_id: chain_id.into(),
    })
}

/// Encode the primary vote. Validator metadata and extensions are excluded.
pub fn vote_sign_bytes(chain_id: &str, vote: &Vote) -> Result<Vec<u8>, Error> {
    if !matches!(
        vote.r#type(),
        SignedMsgType::Prevote | SignedMsgType::Precommit
    ) {
        return Err(Error::Position);
    }
    // A retry can change the extension without changing these bytes.
    // Height and round both use sfixed64 in the canonical protobuf.
    Ok(CanonicalVote {
        r#type: vote.r#type,
        height: vote.height,
        round: vote.round.into(),
        block_id: block_id(vote.block_id.as_ref())?,
        timestamp: vote.timestamp,
        chain_id: chain_id.into(),
    }
    .encode_length_delimited_to_vec())
}

/// Encode the separate statement for a non-nil precommit, even when empty.
///
/// An extension on a prevote or nil precommit is a protocol error.
pub fn vote_extension_sign_bytes(chain_id: &str, vote: &Vote) -> Result<Option<Vec<u8>>, Error> {
    // Go FilePV signs the chain, height, round, and application payload,
    // independently of the block ID and timestamp.
    // https://github.com/cometbft/cometbft/blob/v0.38.27/privval/file.go#L322-L337
    match vote.r#type() {
        SignedMsgType::Precommit if block_id(vote.block_id.as_ref())?.is_some() => Ok(Some(
            CanonicalVoteExtension {
                extension: vote.extension.clone(),
                height: vote.height,
                round: vote.round.into(),
                chain_id: chain_id.into(),
            }
            .encode_length_delimited_to_vec(),
        )),
        SignedMsgType::Prevote | SignedMsgType::Precommit => {
            if !vote.extension.is_empty() || !vote.extension_signature.is_empty() {
                return Err(Error::Extension);
            }
            Ok(None)
        }
        _ => Err(Error::Position),
    }
}

fn position(height: i64, round: i32, step: Step) -> Result<Position, Error> {
    if height < 1 || round < 0 {
        return Err(Error::Position);
    }
    Ok(Position {
        height,
        round,
        step,
    })
}

fn timestamp(value: Option<Timestamp>) -> Result<(), Error> {
    // google.protobuf.Timestamp counts seconds since 1970 UTC. Its
    // calendar spans years 0001 through 9999 with a nonnegative fraction.
    let ts = value.ok_or(Error::Timestamp)?;
    if !(-62_135_596_800..=253_402_300_799).contains(&ts.seconds)
        || !(0..1_000_000_000).contains(&ts.nanos)
    {
        return Err(Error::Timestamp);
    }
    Ok(())
}

fn block_id(block: Option<&BlockId>) -> Result<Option<CanonicalBlockId>, Error> {
    // Go represents nil on the wire with an empty BlockID and part set,
    // but omits the entire block ID in the canonical vote. Never interpret
    // a partially populated block as nil.
    let Some(block) = block else { return Ok(None) };
    if block.hash.is_empty()
        && block
            .part_set_header
            .as_ref()
            .is_none_or(|parts| parts.total == 0 && parts.hash.is_empty())
    {
        return Ok(None);
    }

    // A complete block commits to the block hash and the Merkle root of
    // a nonempty part set. Both are full 32-byte hashes.
    let parts = block.part_set_header.as_ref().ok_or(Error::BlockId)?;
    if block.hash.len() != 32 || parts.total == 0 || parts.hash.len() != 32 {
        return Err(Error::BlockId);
    }
    Ok(Some(CanonicalBlockId {
        hash: block.hash.clone(),
        part_set_header: Some(CanonicalPartSetHeader {
            total: parts.total,
            hash: parts.hash.clone(),
        }),
    }))
}
