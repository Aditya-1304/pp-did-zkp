//! frozen application protocol constants needed before statement compilation
//!
//! this file contains values that must be identical in the holder and verifier.
//! changing one of these values can change request digests, schema identifiers
//! or wire compatibility and therefore requires an explicit protocol decision.

/// textual version placed inside every production v1 verification request.
pub const REQUEST_VERSION: &str = "PPDIDZKP-REQUEST-V1";

/// proof profile selected by the frozen core request.
pub const PROOF_PROFILE: &str = "credx-bbs-v1";

/// minimum exact integer accepted inside a jcs hashed or signed object.
pub const JCS_INTEGER_MIN: i64 = -9_007_199_254_740_991;

/// maximum exact integer accepted inside a jcs hashed or signed object.
pub const JCS_INTEGER_MAX: i64 = 9_007_199_254_740_991;

/// domain separator placed before canonical request bytes before sha-256.
///
/// the terminating zero byte is part of the protocol and must not be removed.
pub const REQUEST_DIGEST_DOMAIN: &[u8] = b"PPDIDZKP-REQUEST-V1\0";

/// sha-256 request digest size in bytes.
pub const REQUEST_DIGEST_BYTES: usize = 32;

/// verifier generated request nonce size after base64url decoding.
pub const REQUEST_NONCE_BYTES: usize = 32;

/// normal request lifetime selected by the verifier service.
///
/// this is a default rather than a universal maximum. the request window itself
/// is still validated using its explicit created and expiry timestamps.
pub const REQUEST_DEFAULT_LIFETIME_SECONDS: i64 = 300;

/// prefix used to bind the complete request digest into the presentation schema.
pub const REQUEST_SCHEMA_ID_PREFIX: &str = "ppdidzkp:req:v1:";

/// one sha-256 issuer definition digest after base64url decoding.
pub const ISSUER_DEFINITION_DIGEST_BYTES: usize = 32;

/// main education policy used by the final project demonstration.
pub const MINIMUM_ISCED_LEVEL: i64 = 6;

/// main maximum education level used by the final project demonstration.
pub const MAXIMUM_ISCED_LEVEL: i64 = 8;

/// default verifier income threshold in whole indian rupees per year.
pub const DEFAULT_MINIMUM_ANNUAL_INCOME_INR: i64 = 800_000;

/// maximum accepted encoded presentation size before decoding.
///
/// the hostile presentation decoder itself is added at the crypto adapter
/// boundary, but the size is owned by the shared protocol.
pub const MAX_PRESENTATION_BASE64URL_CHARS: usize = 87_382;

/// maximum binary presentation size allowed to reach backend deserialization.
pub const MAX_PRESENTATION_DECODED_BYTES: usize = 65_536;
