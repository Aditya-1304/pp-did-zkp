//! request digest and presentation schema id construction
//!
//! the complete canonical request is domain separated and hashed with sha-256.
//! the resulting digest is also embedded into the presentation schema id, which
//! binds the zero knowledge transcript to the exact verifier request.

use domain_model::{VerificationRequestB7V1, VerificationRequestV1};
use sha2::{Digest as _, Sha256};

use crate::{
    ProtocolError,
    canonicalization::{canonicalize_request_b7_v1, canonicalize_request_v1},
    constants::{
        REQUEST_B7_DIGEST_DOMAIN, REQUEST_B7_SCHEMA_ID_PREFIX, REQUEST_DIGEST_BYTES,
        REQUEST_DIGEST_DOMAIN, REQUEST_SCHEMA_ID_PREFIX,
    },
    wire::encode_base64url_no_pad,
};

/// exact 32 byte digest of one canonical verification request.
///
/// the wrapper prevents an arbitrary byte vector from being confused with a
/// request digest once the value crosses into the statement compiler.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RequestDigest([u8; REQUEST_DIGEST_BYTES]);

impl RequestDigest {
    /// creates the strongly typed digest from exactly 32 already hashed bytes.
    pub const fn from_bytes(bytes: [u8; REQUEST_DIGEST_BYTES]) -> Self {
        Self(bytes)
    }

    /// borrows the raw digest bytes for crypto or signature operations.
    pub const fn as_bytes(&self) -> &[u8; REQUEST_DIGEST_BYTES] {
        &self.0
    }

    /// returns the raw digest bytes when ownership is required.
    pub const fn into_bytes(self) -> [u8; REQUEST_DIGEST_BYTES] {
        self.0
    }

    /// returns the protocol textual form without base64 padding.
    pub fn to_base64url(&self) -> String {
        encode_base64url_no_pad(&self.0)
    }
}

/// computes the exact request digest used by verifier signatures and proof binding.
///
/// this function intentionally performs canonicalization safety checks only.
/// semantic v1 acceptance is handled separately by `validate_request_v1`.
pub fn request_digest(request: &VerificationRequestV1) -> Result<RequestDigest, ProtocolError> {
    let canonical = canonicalize_request_v1(request)?;

    let mut hasher = Sha256::new();

    hasher.update(REQUEST_DIGEST_DOMAIN);
    hasher.update(canonical);

    let bytes: [u8; REQUEST_DIGEST_BYTES] = hasher.finalize().into();

    Ok(RequestDigest::from_bytes(bytes))
}

/// computes the digest for the complete B7 request, including its mandatory
/// non-revocation flag and maximum accepted state age.
pub fn request_digest_b7_v1(
    request: &VerificationRequestB7V1,
) -> Result<RequestDigest, ProtocolError> {
    let canonical = canonicalize_request_b7_v1(request)?;

    let mut hasher = Sha256::new();
    hasher.update(REQUEST_B7_DIGEST_DOMAIN);
    hasher.update(canonical);

    let bytes: [u8; REQUEST_DIGEST_BYTES] = hasher.finalize().into();
    Ok(RequestDigest::from_bytes(bytes))
}

/// derives the schema identifier from an already computed request digest.
///
/// keeping this in the shared protocol crate prevents the holder and verifier
/// from developing separate string formatting logic for the same transcript.
pub fn presentation_schema_id_from_digest(digest: &RequestDigest) -> String {
    format!("{REQUEST_SCHEMA_ID_PREFIX}{}", digest.to_base64url())
}

/// canonicalizes and hashes the request before deriving its schema identifier.
pub fn presentation_schema_id(request: &VerificationRequestV1) -> Result<String, ProtocolError> {
    let digest = request_digest(request)?;

    Ok(presentation_schema_id_from_digest(&digest))
}

/// derives the distinct B7 schema identifier from its signed request digest.
pub fn presentation_schema_id_b7_v1(
    request: &VerificationRequestB7V1,
) -> Result<String, ProtocolError> {
    let digest = request_digest_b7_v1(request)?;
    Ok(format!(
        "{REQUEST_B7_SCHEMA_ID_PREFIX}{}",
        digest.to_base64url()
    ))
}
