//! stable failures for issuer definition authentication

use did_resolver::DidResolverError;
use protocol::ProtocolError;
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IssuerDefinitionError {
    #[error(transparent)]
    Protocol(#[from] ProtocolError),

    #[error(transparent)]
    Did(#[from] DidResolverError),

    #[error("unsupported issuer definition version: {found}")]
    UnsupportedDefinitionVersion { found: String },

    #[error("unsupported proof suite: {found}")]
    UnsupportedProofSuite { found: String },

    #[error("unsupported credx revision: {found}")]
    UnsupportedCredxRevision { found: String },

    #[error("issuer definition uses an unsupported issuer did method: {did}")]
    UnsupportedIssuerDidMethod { did: String },

    #[error("credential profile version must be non-zero")]
    InvalidCredentialProfileVersion,

    #[error("issuer public material must be a non-empty json object")]
    InvalidIssuerPublic,

    #[error(
        "issuer definition validity window is invalid: valid_from={valid_from}, valid_until={valid_until}"
    )]
    InvalidDefinitionTimeWindow { valid_from: i64, valid_until: i64 },

    #[error("issuer definition is not yet valid")]
    DefinitionNotYetValid,

    #[error("issuer definition has expired")]
    DefinitionExpired,

    #[error("verification method must belong to the issuer did")]
    VerificationMethodIssuerMismatch,

    #[error("resolved did does not match issuer definition: expected {expected}, got {found}")]
    IssuerDidMismatch { expected: String, found: String },

    #[error("signature verification method does not match definition verification method")]
    SignatureVerificationMethodMismatch,

    #[error("unsupported signature algorithm: {found}")]
    UnsupportedSignatureAlgorithm { found: String },

    #[error("issuer definition digest does not match definition body")]
    DefinitionDigestMismatch,

    #[error("unsupported jwk key type: {found}")]
    InvalidJwkKeyType { found: String },

    #[error("unsupported jwk curve: {found}")]
    InvalidJwkCurve { found: String },

    #[error("invalid ed25519 public key")]
    InvalidEd25519PublicKey,

    #[error("ed25519 signature verification failed")]
    SignatureInvalid,

    #[error("internal issuer-definition invariant failed")]
    InternalInvariant,

    #[error("unsupported revocation-state version: {found}")]
    UnsupportedRevocationStateVersion { found: String },

    #[error("revocation-state sequence number is invalid: {sequence_number}")]
    InvalidRevocationStateSequence { sequence_number: i64 },

    #[error("revocation-state timestamp is invalid: {updated_at}")]
    InvalidRevocationStateTimestamp { updated_at: i64 },

    #[error("revocation state belongs to a different issuer definition")]
    RevocationStateDefinitionMismatch,

    #[error("revocation state is dated in the future")]
    RevocationStateFromFuture,

    #[error("revocation-state sequence rolled backwards from {previous} to {candidate}")]
    RevocationStateRollback { previous: i64, candidate: i64 },

    #[error("conflicting revocation states use the same sequence number")]
    RevocationStateSequenceConflict,
}
