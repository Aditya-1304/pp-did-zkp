//! errors produced while constructing small backend independent domain values
//!
//! this layer only reports mistakes in semantic domain values and request state.
//! protocol, did, trust and crypto failures belong to their own crates instead
//! of getting mixed into one large application error type.

use std::fmt;

use thiserror::Error;

use crate::request_status::RequestStatus;

/// identifies which string backed domain value failed basic construction.
///
/// this is kept separate from the error itself so callers can match failures
/// without depending on human readable error text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DomainValueKind {
    RequestId,
    RequestNonce,
    Did,
    Audience,
    PolicyId,
    CredentialProfileId,
    ProofProfileId,
    VerificationMethodId,
    IssuerDefinitionDigest,
    RequestVersion,
    IssuerDefinitionVersion,
}

impl fmt::Display for DomainValueKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RequestId => f.write_str("request ID"),
            Self::RequestNonce => f.write_str("request nonce"),
            Self::Did => f.write_str("DID"),
            Self::Audience => f.write_str("audience"),
            Self::PolicyId => f.write_str("policy ID"),
            Self::CredentialProfileId => f.write_str("credential profile ID"),
            Self::ProofProfileId => f.write_str("proof profile ID"),
            Self::VerificationMethodId => f.write_str("verification method ID"),
            Self::IssuerDefinitionDigest => f.write_str("issuer definition digest"),
            Self::RequestVersion => f.write_str("request version"),
            Self::IssuerDefinitionVersion => f.write_str("issuer definition version"),
        }
    }
}

/// stable domain errors that can happen before protocol specific validation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DomainModelError {
    #[error("{kind} must not be empty or whitespace-only")]
    EmptyString { kind: DomainValueKind },

    #[error("invalid verification request status transition from {from} to {to}")]
    InvalidRequestStatusTransition {
        from: RequestStatus,
        to: RequestStatus,
    },
}

/// rejects string backed domain values that do not contain any useful value.
///
/// this function is intentionally small. syntax validation for things like
/// did values and base64url belongs to the crate that understands that format.
pub(crate) fn ensure_non_empty(value: &str, kind: DomainValueKind) -> Result<(), DomainModelError> {
    if value.trim().is_empty() {
        return Err(DomainModelError::EmptyString { kind });
    }

    Ok(())
}
