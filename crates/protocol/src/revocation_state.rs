//! Canonical dynamic revocation-state hashing and B7 schema binding.
//!
//! Static issuer credential definitions remain unchanged while
//! accumulator state evolves independently. The issuer signs the
//! canonical state digest, while the optional B7 presentation
//! transcript is additionally bound to both exact state digests.

use domain_model::{
    RevocationStateEnvelopeV1, RevocationStateV1, VerificationRequestB7V1, VerificationRequestV1,
};

use sha2::{Digest as _, Sha256};

use crate::{
    ProtocolError, canonicalize_revocation_state_v1, decode_base64url_exact,
    encode_base64url_no_pad, request_digest, request_digest_b7_v1,
};

use crate::constants::{
    B7_REVOCATION_PRESENTATION_SCHEMA_DOMAIN, B7_REVOCATION_PRESENTATION_SCHEMA_ID_PREFIX,
    REVOCATION_PRESENTATION_SCHEMA_DOMAIN, REVOCATION_PRESENTATION_SCHEMA_ID_PREFIX,
    REVOCATION_STATE_DIGEST_BYTES, REVOCATION_STATE_DIGEST_DOMAIN,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RevocationStateDigest([u8; REVOCATION_STATE_DIGEST_BYTES]);

impl RevocationStateDigest {
    pub const fn from_bytes(bytes: [u8; REVOCATION_STATE_DIGEST_BYTES]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; REVOCATION_STATE_DIGEST_BYTES] {
        &self.0
    }

    pub const fn into_bytes(self) -> [u8; REVOCATION_STATE_DIGEST_BYTES] {
        self.0
    }

    pub fn to_base64url(&self) -> String {
        encode_base64url_no_pad(&self.0)
    }
}

pub fn revocation_state_digest(
    state: &RevocationStateV1,
) -> Result<RevocationStateDigest, ProtocolError> {
    let canonical = canonicalize_revocation_state_v1(state)?;

    let mut hasher = Sha256::new();

    hasher.update(REVOCATION_STATE_DIGEST_DOMAIN);

    hasher.update(canonical);

    let bytes: [u8; REVOCATION_STATE_DIGEST_BYTES] = hasher.finalize().into();

    Ok(RevocationStateDigest::from_bytes(bytes))
}

/// Recomputes the canonical body digest and compares it with
/// the envelope value.
///
/// Signature authentication itself belongs to issuer-definition.
pub fn validated_revocation_state_digest(
    envelope: &RevocationStateEnvelopeV1,
) -> Result<RevocationStateDigest, ProtocolError> {
    let supplied = decode_base64url_exact::<REVOCATION_STATE_DIGEST_BYTES>(
        "revocation_state.state_digest",
        &envelope.state_digest,
    )?;

    let computed = revocation_state_digest(&envelope.state)?;

    if supplied != *computed.as_bytes() {
        return Err(ProtocolError::RevocationStateDigestMismatch);
    }

    Ok(computed)
}

/// The B7 relation must be tied to:
///
/// - the complete signed verifier request
/// - the exact university revocation state
/// - the exact employer revocation state
///
/// A proof made against an old accumulator therefore cannot be
/// reinterpreted under a newer authenticated accumulator state.
pub fn revocation_presentation_schema_id(
    request: &VerificationRequestV1,
    education: &RevocationStateEnvelopeV1,
    employment: &RevocationStateEnvelopeV1,
) -> Result<String, ProtocolError> {
    let request_digest = request_digest(request)?;

    let education_digest = validated_revocation_state_digest(education)?;

    let employment_digest = validated_revocation_state_digest(employment)?;

    let mut hasher = Sha256::new();

    hasher.update(REVOCATION_PRESENTATION_SCHEMA_DOMAIN);

    hasher.update(request_digest.as_bytes());

    // Order is protocol-significant.
    hasher.update(education_digest.as_bytes());

    hasher.update(employment_digest.as_bytes());

    let digest: [u8; 32] = hasher.finalize().into();

    Ok(format!(
        "{}{}",
        REVOCATION_PRESENTATION_SCHEMA_ID_PREFIX,
        encode_base64url_no_pad(&digest,),
    ))
}

/// Derives the B7 schema identifier from the complete B7 request contract and
/// the exact dynamic issuer states. This keeps a freshness-policy mutation from
/// being reused as an equivalent proof transcript.
pub fn b7_revocation_presentation_schema_id(
    request: &VerificationRequestB7V1,
    education: &RevocationStateEnvelopeV1,
    employment: &RevocationStateEnvelopeV1,
) -> Result<String, ProtocolError> {
    let request_digest = request_digest_b7_v1(request)?;
    let education_digest = validated_revocation_state_digest(education)?;
    let employment_digest = validated_revocation_state_digest(employment)?;

    let mut hasher = Sha256::new();
    hasher.update(B7_REVOCATION_PRESENTATION_SCHEMA_DOMAIN);
    hasher.update(request_digest.as_bytes());
    hasher.update(education_digest.as_bytes());
    hasher.update(employment_digest.as_bytes());

    let digest: [u8; 32] = hasher.finalize().into();
    Ok(format!(
        "{}{}",
        B7_REVOCATION_PRESENTATION_SCHEMA_ID_PREFIX,
        encode_base64url_no_pad(&digest),
    ))
}
