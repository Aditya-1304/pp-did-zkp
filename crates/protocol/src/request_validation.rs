//! semantic validation for an authenticated v1 verification request
//!
//! digest reconstruction and semantic acceptance are intentionally separate.
//! callers can first authenticate the exact request bytes and then use this
//! module to decide whether the request can enter the proof flow.

use domain_model::{IssuerDefinitionDigest, VerificationRequestV1};

use crate::{
    canonicalization::validate_request_jcs_integers,
    constants::{PROOF_PROFILE, REQUEST_VERSION},
    wire::{decode_issuer_definition_digest, decode_request_nonce},
    ProtocolError,
};

const EDUCATION_DIGEST_FIELD: &str = "policy.education.accepted_definition_digests[]";

const EMPLOYMENT_DIGEST_FIELD: &str = "policy.employment.accepted_definition_digests[]";

/// validates the protocol rules required before compiling a v1 proof request.
///
/// profile id support is deliberately not checked here. exact credential
/// profile identifiers and claim layouts are owned by `credential-profiles`
/// and will be matched by the deterministic statement compiler in slice 4.
pub fn validate_request_v1(request: &VerificationRequestV1) -> Result<(), ProtocolError> {
    validate_request_jcs_integers(request)?;

    if request.version.as_str() != REQUEST_VERSION {
        return Err(ProtocolError::UnsupportedRequestVersion {
            found: request.version.as_str().to_owned(),
        });
    }

    if request.proof_profile.as_str() != PROOF_PROFILE {
        return Err(ProtocolError::UnsupportedProofProfile {
            found: request.proof_profile.as_str().to_owned(),
        });
    }

    if request.expires_at <= request.created_at {
        return Err(ProtocolError::InvalidRequestTimeWindow {
            created_at: request.created_at,
            expires_at: request.expires_at,
        });
    }

    decode_request_nonce(&request.nonce)?;

    validate_definition_digests(
        "education",
        EDUCATION_DIGEST_FIELD,
        &request.policy.education.accepted_definition_digests,
    )?;

    validate_definition_digests(
        "employment",
        EMPLOYMENT_DIGEST_FIELD,
        &request.policy.employment.accepted_definition_digests,
    )?;

    let education = &request.policy.education;

    if education.minimum_isced_level > education.maximum_isced_level {
        return Err(ProtocolError::InvalidEducationRange {
            minimum: education.minimum_isced_level,
            maximum: education.maximum_isced_level,
        });
    }

    if !request.policy.require_same_holder_binding {
        return Err(ProtocolError::SameHolderBindingRequired);
    }

    if !request.policy.require_current_validity {
        return Err(ProtocolError::CurrentValidityRequired);
    }

    Ok(())
}

/// checks that a policy names at least one definition and every digest has the
/// exact sha-256 byte length after strict base64url decoding.
///
/// this only checks representation. whether a digest is actually trusted is a
/// separate verifier trust decision later in the pipeline.
fn validate_definition_digests(
    credential: &'static str,
    field: &'static str,
    digests: &[IssuerDefinitionDigest],
) -> Result<(), ProtocolError> {
    if digests.is_empty() {
        return Err(ProtocolError::MissingAcceptedDefinitionDigests { credential });
    }

    for digest in digests {
        decode_issuer_definition_digest(digest, field)?;
    }

    Ok(())
}
