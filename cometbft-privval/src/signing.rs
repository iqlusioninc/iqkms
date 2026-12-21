//! Keep the original wire object separate from the exact bytes the provider signs.

use crate::{Error, MAX_MESSAGE_SIZE, Message, Signature, Signer, VerifyingKey, reply};
use prost::Message as _;
use tendermint_proto::v0_38::{
    privval::{SignedProposalResponse, SignedVoteResponse, message::Sum},
    types::{Proposal, Vote},
};

/// Consensus order within a round, independent of numeric wire and journal codes.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Step {
    /// Propose a block.
    Proposal,
    /// Prevote for a block or nil.
    Prevote,
    /// Precommit to a block or nil.
    Precommit,
}

/// Journal ordering within a single chain and validator key.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Position {
    /// Block height, starting at one.
    pub height: i64,
    /// Consensus round, starting at zero.
    pub round: i32,
    /// Operation in this round.
    pub step: Step,
}

/// A validated signing operation with an immutable association between the
/// original message, the configured key, and the bytes to be signed.
///
/// A position alone does not identify a safe retry. Compare the canonical
/// bytes and handle the extension independently before releasing a result.
#[derive(Debug)]
pub struct SignRequest {
    key: VerifyingKey,
    position: Position,
    consensus: Vec<u8>,
    extension: Option<Vec<u8>>,
    body: Box<Body>,
}

#[derive(Clone, Debug)]
pub(super) enum Body {
    Vote(Vote),
    Proposal(Proposal),
}

impl SignRequest {
    pub(super) fn new(
        key: VerifyingKey,
        position: Position,
        consensus: Vec<u8>,
        extension: Option<Vec<u8>>,
        mut body: Body,
    ) -> Result<Self, Error> {
        // Size the complete response before consulting a signing device.
        body.clone().check_response_size(extension.is_some())?;
        body.set_signatures(&[], &[]);
        Ok(Self {
            key,
            position,
            consensus,
            extension,
            body: Box::new(body),
        })
    }

    /// Height, round, and step for a caller's durable signing decision.
    pub fn position(&self) -> Position {
        self.position
    }

    /// Canonical, length-delimited proposal or vote, including the chain ID.
    pub fn sign_bytes(&self) -> &[u8] {
        &self.consensus
    }

    /// Separate sign bytes for a non-nil precommit, even for an empty extension.
    pub fn extension_sign_bytes(&self) -> Option<&[u8]> {
        self.extension.as_deref()
    }

    /// Sign a previously authorized and durably reserved request with Ed25519.
    /// No extra hash, context, or length prefix is applied.
    ///
    /// Callers using async providers can dispatch the two byte strings
    /// directly and pass the resulting signatures to [`Self::finish`].
    pub fn sign(self, signer: &(impl Signer<Signature> + ?Sized)) -> Result<Message, Error> {
        let signature = signer.try_sign(self.sign_bytes()).map_err(Error::Signing)?;
        let extension = self
            .extension_sign_bytes()
            .map(|bytes| signer.try_sign(bytes))
            .transpose()
            .map_err(Error::Signing)?;
        self.finish(signature, extension)
    }

    /// Verify provider results or saved signatures and assemble a privval response.
    /// Persist the result before sending it to the validator.
    pub fn finish(
        mut self,
        signature: Signature,
        extension: Option<Signature>,
    ) -> Result<Message, Error> {
        self.key
            .verify_strict(self.sign_bytes(), &signature)
            .map_err(|_| Error::Signature)?;

        // An extension has its own signed statement. Verify its presence and
        // contents separately, even if the consensus signature was replayed.
        let extension_bytes = match (self.extension_sign_bytes(), extension) {
            (Some(bytes), Some(sig)) => {
                self.key
                    .verify_strict(bytes, &sig)
                    .map_err(|_| Error::Signature)?;
                Some(sig.to_bytes())
            }
            (None, None) => None,
            _ => return Err(Error::Extension),
        };
        self.body.set_signatures(
            &signature.to_bytes(),
            extension_bytes.as_ref().map_or(&[], |b| b.as_slice()),
        );
        Ok(self.body.into_reply())
    }
}

/// Check that a v0.38 vote will fit in the Go remote signer's reply.
///
/// Existing signers can use this before reserving a position. Set
/// `sign_extension` when a second signature will be returned. Both
/// supported tmkms signature formats occupy 64 bytes.
pub fn check_vote_response_size(vote: Vote, sign_extension: bool) -> Result<(), Error> {
    Body::Vote(vote).check_response_size(sign_extension)
}

impl Body {
    fn check_response_size(mut self, sign_extension: bool) -> Result<(), Error> {
        // Include both nested length delimiters, which grow at varint
        // boundaries. A retry may supply old signatures of a different size.
        self.set_signatures(&[0; 64], if sign_extension { &[0; 64] } else { &[] });
        if self.into_reply().encoded_len() > MAX_MESSAGE_SIZE {
            return Err(Error::MessageSize);
        }
        Ok(())
    }

    fn set_signatures(&mut self, consensus: &[u8], extension: &[u8]) {
        match self {
            Self::Proposal(proposal) => consensus.clone_into(&mut proposal.signature),
            Self::Vote(vote) => {
                consensus.clone_into(&mut vote.signature);
                extension.clone_into(&mut vote.extension_signature);
            }
        }
    }

    fn into_reply(self) -> Message {
        reply(match self {
            Self::Proposal(proposal) => Sum::SignedProposalResponse(SignedProposalResponse {
                proposal: Some(proposal),
                error: None,
            }),
            Self::Vote(vote) => Sum::SignedVoteResponse(SignedVoteResponse {
                vote: Some(vote),
                error: None,
            }),
        })
    }
}
