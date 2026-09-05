//! strict base64url handling for protocol values
//!
//! protocol values use the url safe alphabet without padding. decoding is kept
//! strict so multiple textual encodings cannot represent one security-sensitive
//! byte value.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

use domain_model::{IssuerDefinitionDigest, RequestNonce};

use crate::{
    ProtocolError,
    constants::{ISSUER_DEFINITION_DIGEST_BYTES, REQUEST_NONCE_BYTES},
};

/// encodes bytes using the one base64url form accepted by the protocol.
pub fn encode_base64url_no_pad(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// decodes strict canonical unpadded base64url.
pub fn decode_base64url_no_pad(
    field: &'static str,
    encoded: &str,
) -> Result<Vec<u8>, ProtocolError> {
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| ProtocolError::InvalidBase64Url { field })?;

    if encode_base64url_no_pad(&decoded) != encoded {
        return Err(ProtocolError::InvalidBase64Url { field });
    }

    Ok(decoded)
}

/// decodes one exact fixed-length value using strict canonical base64url.
pub fn decode_base64url_exact<const N: usize>(
    field: &'static str,
    encoded: &str,
) -> Result<[u8; N], ProtocolError> {
    let decoded = decode_base64url_no_pad(field, encoded)?;

    if decoded.len() != N {
        return Err(ProtocolError::InvalidDecodedLength {
            field,
            expected: N,
            actual: decoded.len(),
        });
    }

    let mut bytes = [0_u8; N];

    bytes.copy_from_slice(&decoded);

    Ok(bytes)
}

/// creates the wire representation of one exact request nonce.
pub fn encode_request_nonce(nonce: &[u8; REQUEST_NONCE_BYTES]) -> String {
    encode_base64url_no_pad(nonce)
}

/// decodes and validates the request nonce before it reaches crypto.
pub fn decode_request_nonce(
    nonce: &RequestNonce,
) -> Result<[u8; REQUEST_NONCE_BYTES], ProtocolError> {
    decode_base64url_exact("nonce", nonce.as_str())
}

/// creates the textual representation used for one definition digest.
pub fn encode_issuer_definition_digest(digest: &[u8; ISSUER_DEFINITION_DIGEST_BYTES]) -> String {
    encode_base64url_no_pad(digest)
}

/// validates one issuer-definition digest.
pub fn decode_issuer_definition_digest(
    digest: &IssuerDefinitionDigest,
    field: &'static str,
) -> Result<[u8; ISSUER_DEFINITION_DIGEST_BYTES], ProtocolError> {
    decode_base64url_exact(field, digest.as_str())
}
