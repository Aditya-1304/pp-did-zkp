//! strict base64url handling for protocol values
//!
//! protocol values use the url safe alphabet without padding. decoding is kept
//! strict so multiple textual encodings cannot represent the same security
//! sensitive byte value.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

use domain_model::{IssuerDefinitionDigest, RequestNonce};

use crate::{
    constants::{ISSUER_DEFINITION_DIGEST_BYTES, REQUEST_NONCE_BYTES},
    ProtocolError,
};

/// encodes bytes using the one base64url form accepted by the protocol.
pub fn encode_base64url_no_pad(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// creates the wire representation of one exact 32 byte request nonce.
pub fn encode_request_nonce(nonce: &[u8; REQUEST_NONCE_BYTES]) -> String {
    encode_base64url_no_pad(nonce)
}

/// decodes and validates the request nonce before it reaches the crypto backend.
pub fn decode_request_nonce(
    nonce: &RequestNonce,
) -> Result<[u8; REQUEST_NONCE_BYTES], ProtocolError> {
    let decoded = decode_exact("nonce", nonce.as_str(), REQUEST_NONCE_BYTES)?;

    let mut bytes = [0_u8; REQUEST_NONCE_BYTES];
    bytes.copy_from_slice(&decoded);

    Ok(bytes)
}

/// creates the textual representation used for one sha-256 definition digest.
pub fn encode_issuer_definition_digest(digest: &[u8; ISSUER_DEFINITION_DIGEST_BYTES]) -> String {
    encode_base64url_no_pad(digest)
}

/// validates one accepted issuer definition digest from a request policy.
pub fn decode_issuer_definition_digest(
    digest: &IssuerDefinitionDigest,
    field: &'static str,
) -> Result<[u8; ISSUER_DEFINITION_DIGEST_BYTES], ProtocolError> {
    let decoded = decode_exact(field, digest.as_str(), ISSUER_DEFINITION_DIGEST_BYTES)?;

    let mut bytes = [0_u8; ISSUER_DEFINITION_DIGEST_BYTES];
    bytes.copy_from_slice(&decoded);

    Ok(bytes)
}

/// decodes one fixed length protocol value using canonical base64url only.
///
/// decoding is followed by re-encoding and comparison. this makes the
/// canonical textual representation explicit even if dependency behavior ever
/// becomes more permissive in a future version.
fn decode_exact(
    field: &'static str,
    encoded: &str,
    expected_len: usize,
) -> Result<Vec<u8>, ProtocolError> {
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| ProtocolError::InvalidBase64Url { field })?;

    if encode_base64url_no_pad(&decoded) != encoded {
        return Err(ProtocolError::InvalidBase64Url { field });
    }

    if decoded.len() != expected_len {
        return Err(ProtocolError::InvalidDecodedLength {
            field,
            expected: expected_len,
            actual: decoded.len(),
        });
    }

    Ok(decoded)
}
