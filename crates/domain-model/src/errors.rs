use std::fmt;

use thiserror::Error;

use crate::request_status::RequestStatus;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DomainValueKind {
    RequestId,
    Did,
    Audience,
    PolicyId,
    CredentialProfileId,
    ProofProfileId,
    VerificationMethodId,
    RequestVersion,
    IssuerDefinitionVersion,
}

impl fmt::Display for DomainValueKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RequestId => f.write_str("request ID"),
            Self::Did => f.write_str("DID"),
            Self::Audience => f.write_str("audience"),
            Self::PolicyId => f.write_str("policy ID"),
            Self::CredentialProfileId => f.write_str("credential profile ID"),
            Self::ProofProfileId => f.write_str("proof profile ID"),
            Self::VerificationMethodId => f.write_str("verification method ID"),
            Self::RequestVersion => f.write_str("request version"),
            Self::IssuerDefinitionVersion => f.write_str("issuer definition version"),
        }
    }
}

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

pub(crate) fn ensure_non_empty(value: &str, kind: DomainValueKind) -> Result<(), DomainModelError> {
    if value.trim().is_empty() {
        return Err(DomainModelError::EmptyString { kind });
    }

    Ok(())
}
