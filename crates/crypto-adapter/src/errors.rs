//! stable failures exposed by the anonymous credential adapter
//!
//! backend error details stay inside this crate. application crates receive
//! errors describing the failed security boundary without depending on credx
//! internals.

use protocol::ProtocolError;
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CryptoAdapterError {
    #[error(transparent)]
    Protocol(#[from] ProtocolError),

    #[error("credential profile layout invariant failed")]
    ProfileLayoutInvariantViolation,

    #[error("credential data failed semantic validation")]
    CredentialDataInvalid,

    #[error("unsupported {slot} credential profile: expected {expected}, got {found}")]
    UnsupportedCredentialProfile {
        slot: &'static str,
        expected: &'static str,
        found: String,
    },

    #[error("{slot} issuer public schema does not match frozen profile {profile}")]
    IssuerSchemaMismatch {
        slot: &'static str,
        profile: &'static str,
    },

    #[error("numeric field {field} cannot be represented by the pinned backend: {value}")]
    BackendIntegerOutOfRange { field: &'static str, value: i64 },

    #[error(
        "request field {field} is outside its credential profile domain [{minimum}, {maximum}]: {value}"
    )]
    RequestValueOutsideProfileDomain {
        field: &'static str,
        minimum: i64,
        maximum: i64,
        value: i64,
    },

    #[error("backend credential schema construction failed for {profile}")]
    BackendSchemaConstructionFailed { profile: &'static str },

    #[error("issuer public json deserialization failed")]
    IssuerPublicDeserializationFailed,

    #[error("issuer public json serialization failed")]
    IssuerPublicSerializationFailed,

    #[error("issuer secret state serialization failed")]
    IssuerStateSerializationFailed,

    #[error("issuer secret state deserialization failed")]
    IssuerStateDeserializationFailed,

    #[error("unsupported issuer secret state version: {found}")]
    UnsupportedIssuerStateVersion { found: String },

    #[error("restored issuer state does not match the frozen issuer definition")]
    IssuerStatePublicMismatch,

    #[error("blind credential request creation failed")]
    BlindRequestCreationFailed,

    #[error("blind credential request serialization failed")]
    BlindRequestSerializationFailed,

    #[error("blind credential request deserialization failed")]
    BlindRequestDeserializationFailed,

    #[error("blind credential signing failed")]
    BlindSigningFailed,

    #[error("blind credential response serialization failed")]
    BlindCredentialSerializationFailed,

    #[error("blind credential response deserialization failed")]
    BlindCredentialDeserializationFailed,

    #[error("blind credential was returned under unexpected issuer material")]
    BlindCredentialIssuerMismatch,

    #[error("credential finalization failed")]
    CredentialFinalizationFailed,

    #[error("credential serialization failed")]
    CredentialSerializationFailed,

    #[error("credential deserialization failed")]
    CredentialDeserializationFailed,

    #[error("stored holder link secret has an invalid scalar encoding")]
    InvalidHolderLinkSecretEncoding,

    #[error("revocation id must not be empty")]
    InvalidRevocationId,

    #[error("compiled presentation schema serialization failed")]
    CompiledSchemaSerializationFailed,

    #[error("duplicate statement id detected while compiling the presentation schema")]
    StatementIdCollision,

    #[error("compiled statement count is invalid: expected {expected}, got {actual}")]
    StatementShapeInvariant { expected: usize, actual: usize },

    #[error("credential issuer does not match expected frozen issuer material")]
    CredentialIssuerMismatch,

    #[error("compound presentation creation failed")]
    PresentationCreationFailed,

    #[error("presentation serialization failed")]
    PresentationSerializationFailed,

    #[error("presentation exceeds the supported transport size")]
    PresentationTooLarge,

    #[error("presentation deserialization failed")]
    PresentationDeserializationFailed,

    #[error("presentation structure does not match the compiled schema")]
    PresentationStructureInvalid,

    #[error("presentation cryptographic verification failed")]
    PresentationCryptoInvalid,

    #[error("full-disclosure baseline serialization failed")]
    FullDisclosureSerializationFailed,

    #[error("full-disclosure baseline deserialization failed")]
    FullDisclosureDeserializationFailed,

    #[error("full-disclosure baseline structure is invalid")]
    FullDisclosureStructureInvalid,

    #[error("full-disclosure credential signature verification failed")]
    FullDisclosureCryptoInvalid,

    #[error("full-disclosure policy evaluation failed")]
    FullDisclosurePolicyUnsatisfied,

    #[error("revocation registry mutation failed")]
    RevocationMutationFailed,

    #[error("credential is revoked or does not belong to the issuer active revocation set")]
    CredentialRevoked,

    #[error("credential revocation witness refresh failed")]
    RevocationWitnessRefreshFailed,

    #[error("revocation accumulator encoding is invalid")]
    RevocationAccumulatorInvalid,

    #[error("{slot} revocation state does not belong to an accepted issuer definition")]
    RevocationDefinitionNotAccepted { slot: &'static str },

    #[error("{slot} credential does not contain a witness for the selected revocation state")]
    CredentialRevocationStateMismatch { slot: &'static str },
}
