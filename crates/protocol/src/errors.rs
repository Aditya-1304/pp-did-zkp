//! stable failures produced by the shared protocol boundary
//!
//! these errors describe malformed or unsupported protocol data without
//! leaking serialization or cryptographic implementation details.

use thiserror::Error;

/// errors returned while canonicalizing, validating or decoding protocol data.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ProtocolError {
    #[error("unsupported request version: {found}")]
    UnsupportedRequestVersion { found: String },

    #[error("unsupported proof profile: {found}")]
    UnsupportedProofProfile { found: String },

    #[error(
        "request expiry must be greater than creation time: created_at={created_at}, expires_at={expires_at}"
    )]
    InvalidRequestTimeWindow { created_at: i64, expires_at: i64 },

    #[error("jcs integer field {field} is outside the exact interoperable range: {value}")]
    JcsIntegerOutOfRange { field: &'static str, value: i64 },

    #[error("jcs numeric member {path} is not an exact supported integer: {value}")]
    InvalidJcsJsonNumber { path: String, value: String },

    #[error("education range is invalid: minimum={minimum}, maximum={maximum}")]
    InvalidEducationRange { minimum: i64, maximum: i64 },

    #[error(
        "unsupported education bounds for v1: expected {expected_minimum} through {expected_maximum}, got {found_minimum} through {found_maximum}"
    )]
    UnsupportedEducationBounds {
        expected_minimum: i64,
        expected_maximum: i64,
        found_minimum: i64,
        found_maximum: i64,
    },

    #[error("at least one accepted issuer definition digest is required for {credential}")]
    MissingAcceptedDefinitionDigests { credential: &'static str },

    #[error("v1 requires same holder binding")]
    SameHolderBindingRequired,

    #[error("v1 requires current credential validity")]
    CurrentValidityRequired,

    #[error("B7 requires the signed request to require non-revocation")]
    NonRevocationRequired,

    #[error("invalid maximum revocation-state age: expected 1 through {maximum}, got {found}")]
    InvalidRevocationStateAge { maximum: i64, found: i64 },

    #[error("{field} is not strict unpadded base64url")]
    InvalidBase64Url { field: &'static str },

    #[error("{field} has invalid decoded length: expected {expected}, got {actual}")]
    InvalidDecodedLength {
        field: &'static str,
        expected: usize,
        actual: usize,
    },

    #[error("protocol object canonicalization failed")]
    CanonicalizationFailed,

    #[error("revocation state digest does not match canonical revocation state body")]
    RevocationStateDigestMismatch,
}
