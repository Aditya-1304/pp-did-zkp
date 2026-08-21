//! protects the exact request bytes, digest and schema id used by v1
//!
//! these tests are intentionally strict. changing a golden value here is not a
//! normal refactor because it can change what holder and verifier believe they
//! are proving and verifying.

use domain_model::{
    Audience, CredentialProfileId, Did, EducationPolicyV1, EmploymentPolicyV1,
    IssuerDefinitionDigest, PolicyId, PolicyVersion, ProofProfileId, RequestId, RequestNonce,
    RequestVersion, VerificationPolicyV1, VerificationRequestV1, VerifierContextV1,
};

use protocol::{
    ProtocolError, canonicalize_request_v1,
    constants::{
        ISSUER_DEFINITION_DIGEST_BYTES, JCS_INTEGER_MAX, REQUEST_NONCE_BYTES, REQUEST_VERSION,
    },
    decode_request_nonce, encode_issuer_definition_digest, encode_request_nonce,
    presentation_schema_id, request_digest, validate_request_v1,
};

fn definition_digest(byte: u8) -> IssuerDefinitionDigest {
    let bytes = [byte; ISSUER_DEFINITION_DIGEST_BYTES];

    IssuerDefinitionDigest::new(encode_issuer_definition_digest(&bytes)).unwrap()
}

fn request_nonce(byte: u8) -> RequestNonce {
    let bytes = [byte; REQUEST_NONCE_BYTES];

    RequestNonce::new(encode_request_nonce(&bytes)).unwrap()
}

fn sample_request() -> VerificationRequestV1 {
    VerificationRequestV1 {
        version: RequestVersion::new(REQUEST_VERSION).unwrap(),

        request_id: RequestId::new("request-001").unwrap(),

        verifier: VerifierContextV1 {
            did: Did::new("did:web:verifier.example").unwrap(),

            audience: Audience::new("https://verifier.example").unwrap(),
        },

        created_at: 1_786_387_200,
        expires_at: 1_786_387_500,
        verification_day: 20_675,

        nonce: request_nonce(0),

        proof_profile: ProofProfileId::new("credx-bbs-v1").unwrap(),

        policy: VerificationPolicyV1 {
            policy_id: PolicyId::new("employment-eligibility-v1").unwrap(),

            policy_version: PolicyVersion::new(1),

            education: EducationPolicyV1 {
                credential_profile: CredentialProfileId::new("EducationCredentialV1").unwrap(),

                accepted_definition_digests: vec![definition_digest(0x11)],

                minimum_isced_level: 6,
                maximum_isced_level: 8,
            },

            employment: EmploymentPolicyV1 {
                credential_profile: CredentialProfileId::new("EmploymentIncomeCredentialV1")
                    .unwrap(),

                accepted_definition_digests: vec![definition_digest(0x22)],

                minimum_annual_income_inr: 800_000,
            },

            require_same_holder_binding: true,
            require_current_validity: true,
        },
    }
}

#[test]
fn valid_frozen_request_passes_protocol_validation() {
    validate_request_v1(&sample_request()).unwrap();
}

#[test]
fn request_nonce_round_trips_as_exact_32_bytes() {
    let request = sample_request();

    assert_eq!(
        decode_request_nonce(&request.nonce).unwrap(),
        [0_u8; REQUEST_NONCE_BYTES]
    );
}

#[test]
fn canonical_request_matches_the_production_golden_vector() {
    let canonical = canonicalize_request_v1(&sample_request()).unwrap();

    let canonical = String::from_utf8(canonical).unwrap();

    let expected = concat!(
        "{\"created_at\":1786387200,",
        "\"expires_at\":1786387500,",
        "\"nonce\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",",
        "\"policy\":{",
        "\"education\":{",
        "\"accepted_definition_digests\":[\"ERERERERERERERERERERERERERERERERERERERERERE\"],",
        "\"credential_profile\":\"EducationCredentialV1\",",
        "\"maximum_isced_level\":8,",
        "\"minimum_isced_level\":6",
        "},",
        "\"employment\":{",
        "\"accepted_definition_digests\":[\"IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI\"],",
        "\"credential_profile\":\"EmploymentIncomeCredentialV1\",",
        "\"minimum_annual_income_inr\":800000",
        "},",
        "\"policy_id\":\"employment-eligibility-v1\",",
        "\"policy_version\":1,",
        "\"require_current_validity\":true,",
        "\"require_same_holder_binding\":true",
        "},",
        "\"proof_profile\":\"credx-bbs-v1\",",
        "\"request_id\":\"request-001\",",
        "\"verification_day\":20675,",
        "\"verifier\":{",
        "\"audience\":\"https://verifier.example\",",
        "\"did\":\"did:web:verifier.example\"",
        "},",
        "\"version\":\"PPDIDZKP-REQUEST-V1\"",
        "}"
    );

    assert_eq!(canonical, expected);
}

#[test]
fn request_digest_matches_the_production_golden_vector() {
    let digest = request_digest(&sample_request()).unwrap();

    assert_eq!(
        digest.into_bytes(),
        [
            0x16, 0xac, 0x1e, 0x1b, 0x9f, 0x75, 0x05, 0x92, 0x7f, 0x25, 0xcf, 0xb7, 0x28, 0x4a,
            0x9c, 0x90, 0x0e, 0x94, 0x5b, 0xb9, 0x67, 0x38, 0xf7, 0xb3, 0xd9, 0xc2, 0xf9, 0xce,
            0x7a, 0x62, 0xc8, 0x83,
        ]
    );
}

#[test]
fn presentation_schema_id_matches_the_production_golden_vector() {
    let id = presentation_schema_id(&sample_request()).unwrap();

    assert_eq!(
        id,
        "ppdidzkp:req:v1:FqweG591BZJ_Jc-3KEqckA6UW7lnOPez2cL5znpiyIM"
    );
}

#[test]
fn every_security_relevant_request_mutation_changes_the_digest() {
    let request = sample_request();
    let baseline = request_digest(&request).unwrap();

    let mut changed_audience = request.clone();
    changed_audience.verifier.audience = Audience::new("https://other-verifier.example").unwrap();

    assert_ne!(request_digest(&changed_audience).unwrap(), baseline);

    let mut changed_income = request.clone();
    changed_income.policy.employment.minimum_annual_income_inr = 900_000;

    assert_ne!(request_digest(&changed_income).unwrap(), baseline);

    let mut changed_day = request.clone();
    changed_day.verification_day += 1;

    assert_ne!(request_digest(&changed_day).unwrap(), baseline);

    let mut changed_nonce = request.clone();
    changed_nonce.nonce = request_nonce(1);

    assert_ne!(request_digest(&changed_nonce).unwrap(), baseline);

    let mut changed_definition = request.clone();
    changed_definition
        .policy
        .education
        .accepted_definition_digests = vec![definition_digest(0x33)];

    assert_ne!(request_digest(&changed_definition).unwrap(), baseline);
}

#[test]
fn digest_reconstruction_is_separate_from_v1_acceptance() {
    let mut request = sample_request();

    request.version = RequestVersion::new("PPDIDZKP-REQUEST-V99").unwrap();

    assert!(request_digest(&request).is_ok());

    assert_eq!(
        validate_request_v1(&request).unwrap_err(),
        ProtocolError::UnsupportedRequestVersion {
            found: "PPDIDZKP-REQUEST-V99".to_owned(),
        }
    );
}

#[test]
fn unsupported_proof_profile_is_rejected() {
    let mut request = sample_request();

    request.proof_profile = ProofProfileId::new("unknown-proof-profile").unwrap();

    assert_eq!(
        validate_request_v1(&request).unwrap_err(),
        ProtocolError::UnsupportedProofProfile {
            found: "unknown-proof-profile".to_owned(),
        }
    );
}

#[test]
fn request_expiry_must_be_after_creation() {
    let mut request = sample_request();

    request.expires_at = request.created_at;

    assert_eq!(
        validate_request_v1(&request).unwrap_err(),
        ProtocolError::InvalidRequestTimeWindow {
            created_at: request.created_at,
            expires_at: request.created_at,
        }
    );
}

#[test]
fn invalid_education_range_is_rejected() {
    let mut request = sample_request();

    request.policy.education.minimum_isced_level = 8;
    request.policy.education.maximum_isced_level = 6;

    assert_eq!(
        validate_request_v1(&request).unwrap_err(),
        ProtocolError::InvalidEducationRange {
            minimum: 8,
            maximum: 6,
        }
    );
}

#[test]
fn empty_definition_digest_lists_are_rejected() {
    let mut request = sample_request();

    request.policy.education.accepted_definition_digests.clear();

    assert_eq!(
        validate_request_v1(&request).unwrap_err(),
        ProtocolError::MissingAcceptedDefinitionDigests {
            credential: "education",
        }
    );
}

#[test]
fn malformed_definition_digest_is_rejected() {
    let mut request = sample_request();

    request.policy.employment.accepted_definition_digests =
        vec![IssuerDefinitionDigest::new("not_base64url!").unwrap()];

    assert_eq!(
        validate_request_v1(&request).unwrap_err(),
        ProtocolError::InvalidBase64Url {
            field: "policy.employment.accepted_definition_digests[]",
        }
    );
}

#[test]
fn padded_nonce_is_rejected() {
    let mut request = sample_request();

    request.nonce = RequestNonce::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").unwrap();

    assert_eq!(
        validate_request_v1(&request).unwrap_err(),
        ProtocolError::InvalidBase64Url { field: "nonce" }
    );
}

#[test]
fn nonce_with_wrong_decoded_length_is_rejected() {
    let short_nonce = [0_u8; REQUEST_NONCE_BYTES - 1];

    let mut request = sample_request();

    request.nonce = RequestNonce::new(protocol::encode_base64url_no_pad(&short_nonce)).unwrap();

    assert_eq!(
        validate_request_v1(&request).unwrap_err(),
        ProtocolError::InvalidDecodedLength {
            field: "nonce",
            expected: REQUEST_NONCE_BYTES,
            actual: REQUEST_NONCE_BYTES - 1,
        }
    );
}

#[test]
fn same_holder_binding_is_mandatory_in_core_v1() {
    let mut request = sample_request();

    request.policy.require_same_holder_binding = false;

    assert_eq!(
        validate_request_v1(&request).unwrap_err(),
        ProtocolError::SameHolderBindingRequired
    );
}

#[test]
fn current_validity_is_mandatory_in_core_v1() {
    let mut request = sample_request();

    request.policy.require_current_validity = false;

    assert_eq!(
        validate_request_v1(&request).unwrap_err(),
        ProtocolError::CurrentValidityRequired
    );
}

#[test]
fn integer_outside_the_jcs_exact_range_is_rejected_before_hashing() {
    let mut request = sample_request();

    request.created_at = JCS_INTEGER_MAX + 1;

    assert_eq!(
        request_digest(&request).unwrap_err(),
        ProtocolError::JcsIntegerOutOfRange {
            field: "created_at",
            value: JCS_INTEGER_MAX + 1,
        }
    );
}

#[test]
fn fractional_integer_wire_value_is_rejected_during_deserialization() {
    let json = serde_json::to_string(&sample_request()).unwrap();

    let json = json.replacen("\"created_at\":1786387200", "\"created_at\":1.5", 1);

    assert!(serde_json::from_str::<VerificationRequestV1>(&json).is_err());
}

#[test]
fn negative_zero_integer_wire_value_is_rejected_during_deserialization() {
    let json = serde_json::to_string(&sample_request()).unwrap();

    let json = json.replacen("\"created_at\":1786387200", "\"created_at\":-0", 1);

    assert!(serde_json::from_str::<VerificationRequestV1>(&json).is_err());
}

#[test]
fn education_bounds_are_fixed_by_core_v1() {
    let mut request = sample_request();

    request.policy.education.minimum_isced_level = 5;
    request.policy.education.maximum_isced_level = 8;

    assert_eq!(
        validate_request_v1(&request).unwrap_err(),
        ProtocolError::UnsupportedEducationBounds {
            expected_minimum: 6,
            expected_maximum: 8,
            found_minimum: 5,
            found_maximum: 8,
        }
    );
}
