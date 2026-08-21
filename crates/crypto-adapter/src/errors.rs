//! stable failures exposed by the anonymous credential adapter
//!
//! backend error details stay inside this crate. application crates receive
//! errors that describe which security boundary failed without becoming
//! coupled to credx error enums or serialization internals.

use protocol::ProtocolError;
use thiserror::Error;

/// failures that can happen while translating project semantics into credx.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CryptoAdapterError {
    #[error(transparent)]
    Protocol(#[from] ProtocolError),

    #[error("credential profile layout invariant failed")]
    ProfileLayoutInvariantViolation,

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

    #[error("backend credential schema construction failed for {profile}")]
    BackendSchemaConstructionFailed { profile: &'static str },

    #[error("issuer public json deserialization failed")]
    IssuerPublicDeserializationFailed,

    #[error("issuer public json serialization failed")]
    IssuerPublicSerializationFailed,

    #[error("compiled presentation schema serialization failed")]
    CompiledSchemaSerializationFailed,

    #[error("duplicate statement id detected while compiling the presentation schema")]
    StatementIdCollision,

    #[error("compiled statement count is invalid: expected {expected}, got {actual}")]
    StatementShapeInvariant { expected: usize, actual: usize },
}
