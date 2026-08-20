//! jcs safety checks and canonical request serialization
//!
//! request hashing only works when both sides serialize the same semantic
//! object into exactly the same bytes. every integer is therefore checked
//! against the project's exact jcs range before rfc 8785 serialization.

use domain_model::VerificationRequestV1;

use crate::{
    constants::{JCS_INTEGER_MAX, JCS_INTEGER_MIN},
    ProtocolError,
};

/// checks one signed integer before it enters a jcs hashed object.
pub fn validate_jcs_integer(field: &'static str, value: i64) -> Result<(), ProtocolError> {
    if !(JCS_INTEGER_MIN..=JCS_INTEGER_MAX).contains(&value) {
        return Err(ProtocolError::JcsIntegerOutOfRange { field, value });
    }

    Ok(())
}

/// checks every signed integer currently present in the v1 request model.
///
/// policy versions use `u32`, whose complete range is already below the jcs
/// exact integer maximum. the signed fields still need an explicit boundary
/// check because their rust `i64` range is much larger.
pub fn validate_request_jcs_integers(request: &VerificationRequestV1) -> Result<(), ProtocolError> {
    validate_jcs_integer("created_at", request.created_at)?;

    validate_jcs_integer("expires_at", request.expires_at)?;

    validate_jcs_integer("verification_day", request.verification_day)?;

    validate_jcs_integer(
        "policy.education.minimum_isced_level",
        request.policy.education.minimum_isced_level,
    )?;

    validate_jcs_integer(
        "policy.education.maximum_isced_level",
        request.policy.education.maximum_isced_level,
    )?;

    validate_jcs_integer(
        "policy.employment.minimum_annual_income_inr",
        request.policy.employment.minimum_annual_income_inr,
    )?;

    Ok(())
}

/// serializes the request into the exact rfc 8785 byte representation.
///
/// this function only checks requirements needed for deterministic hashing. it
/// intentionally does not reject unsupported versions or policy choices because
/// callers must still be able to recompute the digest of a signed request before
/// deciding whether that authenticated request is supported.
pub fn canonicalize_request_v1(request: &VerificationRequestV1) -> Result<Vec<u8>, ProtocolError> {
    validate_request_jcs_integers(request)?;

    serde_json_canonicalizer::to_vec(request).map_err(|_| ProtocolError::CanonicalizationFailed)
}
