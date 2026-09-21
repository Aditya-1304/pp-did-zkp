//! jcs safety checks and canonical protocol serialization
//!
//! application objects that are hashed or signed must produce identical bytes
//! across implementations. integer-valued data is therefore constrained to the
//! project's exact jcs-safe range before rfc 8785 serialization.

use domain_model::{
    IssuerCredentialDefinitionV1, RevocationStateV1, VerificationRequestB7V1, VerificationRequestV1,
};

use serde_json::Value;

use crate::{
    ProtocolError,
    constants::{JCS_INTEGER_MAX, JCS_INTEGER_MIN},
};

/// checks one signed integer before it enters a jcs hashed object.
pub fn validate_jcs_integer(field: &'static str, value: i64) -> Result<(), ProtocolError> {
    if !(JCS_INTEGER_MIN..=JCS_INTEGER_MAX).contains(&value) {
        return Err(ProtocolError::JcsIntegerOutOfRange { field, value });
    }

    Ok(())
}

/// checks every signed integer currently present in a v1 request.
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

/// checks the B7 extension's numeric freshness policy and its embedded B5 request.
pub fn validate_request_b7_jcs_integers(
    request: &VerificationRequestB7V1,
) -> Result<(), ProtocolError> {
    validate_request_jcs_integers(&request.base_request)?;
    validate_jcs_integer(
        "maximum_state_age_seconds",
        request.maximum_state_age_seconds,
    )
}

/// validates all integer-valued members of an issuer definition.
///
/// the backend public snapshot is represented as opaque json in the domain
/// model, so its nested numeric members are checked recursively here as well.
pub fn validate_issuer_definition_jcs_integers(
    definition: &IssuerCredentialDefinitionV1,
) -> Result<(), ProtocolError> {
    validate_jcs_integer("valid_from", definition.valid_from)?;

    validate_jcs_integer("valid_until", definition.valid_until)?;

    validate_json_integer_tree(&definition.issuer_public, "issuer_public")
}

/// serializes a request into its exact rfc 8785 byte representation.
pub fn canonicalize_request_v1(request: &VerificationRequestV1) -> Result<Vec<u8>, ProtocolError> {
    validate_request_jcs_integers(request)?;

    serde_json_canonicalizer::to_vec(request).map_err(|_| ProtocolError::CanonicalizationFailed)
}

/// serializes the complete separately versioned B7 request for signing.
pub fn canonicalize_request_b7_v1(
    request: &VerificationRequestB7V1,
) -> Result<Vec<u8>, ProtocolError> {
    validate_request_b7_jcs_integers(request)?;

    serde_json_canonicalizer::to_vec(request).map_err(|_| ProtocolError::CanonicalizationFailed)
}

/// serializes one issuer definition into the exact bytes that are hashed.
///
/// semantic support checks remain separate from canonicalization so an
/// authenticated unsupported object can still have its digest reconstructed.
pub fn canonicalize_issuer_definition_v1(
    definition: &IssuerCredentialDefinitionV1,
) -> Result<Vec<u8>, ProtocolError> {
    validate_issuer_definition_jcs_integers(definition)?;

    serde_json_canonicalizer::to_vec(definition).map_err(|_| ProtocolError::CanonicalizationFailed)
}

/// Validates integer-valued members of the signed dynamic
/// revocation-state body before RFC 8785 canonicalization.
pub fn validate_revocation_state_jcs_integers(
    state: &RevocationStateV1,
) -> Result<(), ProtocolError> {
    validate_jcs_integer("revocation_state.sequence_number", state.sequence_number)?;

    validate_jcs_integer("revocation_state.updated_at", state.updated_at)?;

    Ok(())
}

/// Serializes the signed revocation-state body into its exact
/// RFC 8785 representation.
///
/// The signature and digest envelope are intentionally excluded.
pub fn canonicalize_revocation_state_v1(
    state: &RevocationStateV1,
) -> Result<Vec<u8>, ProtocolError> {
    validate_revocation_state_jcs_integers(state)?;

    serde_json_canonicalizer::to_vec(state).map_err(|_| ProtocolError::CanonicalizationFailed)
}

/// checks every json number inside the opaque issuer-public snapshot.
///
/// the frozen backend representation only requires integer-valued numbers.
/// rejecting fractional values here prevents implementation-dependent numeric
/// interpretation from entering a signed credential definition.
fn validate_json_integer_tree(value: &Value, path: &str) -> Result<(), ProtocolError> {
    match value {
        Value::Null | Value::Bool(_) | Value::String(_) => {}

        Value::Number(number) => {
            if let Some(value) = number.as_i64() {
                if !(JCS_INTEGER_MIN..=JCS_INTEGER_MAX).contains(&value) {
                    return Err(ProtocolError::InvalidJcsJsonNumber {
                        path: path.to_owned(),
                        value: number.to_string(),
                    });
                }
            } else if let Some(value) = number.as_u64() {
                if value > JCS_INTEGER_MAX as u64 {
                    return Err(ProtocolError::InvalidJcsJsonNumber {
                        path: path.to_owned(),
                        value: number.to_string(),
                    });
                }
            } else {
                return Err(ProtocolError::InvalidJcsJsonNumber {
                    path: path.to_owned(),
                    value: number.to_string(),
                });
            }
        }

        Value::Array(values) => {
            for (index, child) in values.iter().enumerate() {
                let child_path = format!("{path}[{index}]");

                validate_json_integer_tree(child, &child_path)?;
            }
        }

        Value::Object(values) => {
            for (key, child) in values {
                let child_path = format!("{path}.{key}");

                validate_json_integer_tree(child, &child_path)?;
            }
        }
    }

    Ok(())
}
