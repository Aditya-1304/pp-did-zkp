//! frozen application protocol constants
//!
//! values in this module are shared protocol material. changing a cryptographic
//! constant requires an explicit protocol-version decision and, where relevant,
//! compound-presentation revalidation.

/// textual version placed inside every production v1 verification request.
pub const REQUEST_VERSION: &str = "PPDIDZKP-REQUEST-V1";

/// Separately versioned request contract that explicitly requires B7.
pub const REQUEST_B7_VERSION: &str = "PPDIDZKP-REQUEST-B7-V1";

/// textual version placed inside every issuer credential definition.
pub const ISSUER_DEFINITION_VERSION: &str = "IssuerCredentialDefinitionV1";

/// proof profile selected by the frozen core protocol.
pub const PROOF_PROFILE: &str = "credx-bbs-v1";

/// Proof profile for signed requests that require private non-revocation.
pub const B7_PROOF_PROFILE: &str = "credx-bbs-b7-v1";

/// Envelope identifier kept separate from the frozen B5 presentation.
pub const B7_PRESENTATION_ENVELOPE_VERSION: &str = "PPDIDZKP-PRESENTATION-B7-V1";

/// Prototype ceiling on a signed request's accepted revocation-state age.
pub const B7_MAX_REVOCATION_STATE_AGE_SECONDS: i64 = 86_400;

/// validated credx package version.
pub const CREDX_VERSION: &str = "0.2.1";

/// validated anonymous credential backend source revision.
pub const CREDX_GIT_REVISION: &str = "691297a7f9ffcc1f51a5d30741086402d64544c9";

/// minimum exact integer accepted inside a jcs hashed or signed object.
pub const JCS_INTEGER_MIN: i64 = -9_007_199_254_740_991;

/// maximum exact integer accepted inside a jcs hashed or signed object.
pub const JCS_INTEGER_MAX: i64 = 9_007_199_254_740_991;

/// domain separator placed before canonical request bytes before sha-256.
///
/// the terminating zero byte is part of the protocol.
pub const REQUEST_DIGEST_DOMAIN: &[u8] = b"PPDIDZKP-REQUEST-V1\0";

/// Domain separator for the signed request contract that requires B7.
pub const REQUEST_B7_DIGEST_DOMAIN: &[u8] = b"PPDIDZKP-REQUEST-B7-V1\0";

/// domain separator placed before canonical issuer-definition bytes.
pub const ISSUER_DEFINITION_DIGEST_DOMAIN: &[u8] = b"PPDIDZKP-ISSUER-DEFINITION-V1\0";

/// sha-256 request digest size.
pub const REQUEST_DIGEST_BYTES: usize = 32;

/// verifier generated request nonce size after decoding.
pub const REQUEST_NONCE_BYTES: usize = 32;

/// sha-256 issuer-definition digest size.
pub const ISSUER_DEFINITION_DIGEST_BYTES: usize = 32;

/// normal request lifetime selected by the verifier service.
pub const REQUEST_DEFAULT_LIFETIME_SECONDS: i64 = 300;

/// prefix binding the complete request into the presentation schema.
pub const REQUEST_SCHEMA_ID_PREFIX: &str = "ppdidzkp:req:v1:";

/// Schema prefix for the separately versioned B7 request digest.
pub const REQUEST_B7_SCHEMA_ID_PREFIX: &str = "ppdidzkp:req:b7:v1:";

/// algorithm identifier used by definition and verifier request signatures.
pub const SERVICE_SIGNATURE_ALGORITHM: &str = "Ed25519";

/// jwk key type accepted for ordinary project ed25519 did keys.
pub const ED25519_PUBLIC_JWK_KTY: &str = "OKP";

/// jwk curve accepted for ordinary project ed25519 did keys.
pub const ED25519_PUBLIC_JWK_CRV: &str = "Ed25519";

/// raw ed25519 public key size.
pub const ED25519_PUBLIC_KEY_BYTES: usize = 32;

/// raw ed25519 signature size.
pub const ED25519_SIGNATURE_BYTES: usize = 64;

/// did relationship authorizing issuer-definition signatures.
pub const ISSUER_DEFINITION_KEY_RELATIONSHIP: &str = "assertionMethod";

/// did relationship authorizing verifier request signatures.
pub const VERIFIER_REQUEST_KEY_RELATIONSHIP: &str = "authentication";

/// network did method used by the final demonstration.
pub const FINAL_DEMO_DID_METHOD: &str = "did:web";

/// did method reserved for deterministic fixtures/tests.
pub const TEST_DID_METHOD: &str = "did:key";

/// main education policy used by the final project demonstration.
pub const MINIMUM_ISCED_LEVEL: i64 = 6;

/// main maximum education level.
pub const MAXIMUM_ISCED_LEVEL: i64 = 8;

/// default income threshold in whole indian rupees per year.
pub const DEFAULT_MINIMUM_ANNUAL_INCOME_INR: i64 = 800_000;

/// maximum encoded presentation size before decoding.
pub const MAX_PRESENTATION_BASE64URL_CHARS: usize = 87_382;

/// maximum decoded presentation bytes reaching backend deserialization.
pub const MAX_PRESENTATION_DECODED_BYTES: usize = 65_536;

/// application envelope carrying one base64url serde-bare presentation.
pub const PRESENTATION_ENVELOPE_VERSION: &str = "PPDIDZKP-PRESENTATION-V1";

/// version attached to structured verification results.
pub const VERIFICATION_RESULT_VERSION: &str = "PPDIDZKP-VERIFICATION-RESULT-V1";

/// mandatory core does not claim active non-revocation.
pub const CORE_REVOCATION_STATUS: &str = "NOT_CHECKED";

// ============================================================
// Milestone-9 optional revocation extension
// ============================================================

/// Signed dynamic accumulator state format.
///
/// This is intentionally separate from the frozen issuer
/// credential-definition version because credential definitions
/// remain static while revocation state changes over time.
pub const REVOCATION_STATE_VERSION: &str = "PPDIDZKP-REVOCATION-STATE-V1";

/// Domain separation for the SHA-256 digest of a canonical
/// RevocationStateV1 object.
pub const REVOCATION_STATE_DIGEST_DOMAIN: &[u8] = b"PPDIDZKP-REVOCATION-STATE-V1\0";

pub const REVOCATION_STATE_DIGEST_BYTES: usize = 32;

/// Pinned vb20/BLS12-381 accumulator encoding.
pub const REVOCATION_ACCUMULATOR_BYTES: usize = 48;

/// Domain separation for the optional B7 presentation schema.
///
/// B7 must be transcript-bound not only to the verification
/// request, but also to the exact authenticated accumulator
/// states selected by the verifier.
pub const REVOCATION_PRESENTATION_SCHEMA_DOMAIN: &[u8] =
    b"PPDIDZKP-REVOCATION-PRESENTATION-SCHEMA-V1\0";

pub const REVOCATION_PRESENTATION_SCHEMA_ID_PREFIX: &str = "ppdidzkp:revocation:v1:";

/// Domain separation for a B7 schema bound to the separately signed request contract.
pub const B7_REVOCATION_PRESENTATION_SCHEMA_DOMAIN: &[u8] =
    b"PPDIDZKP-REVOCATION-PRESENTATION-B7-V1\0";

pub const B7_REVOCATION_PRESENTATION_SCHEMA_ID_PREFIX: &str = "ppdidzkp:revocation:b7:v1:";
