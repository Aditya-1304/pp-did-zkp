//! checks the exact nested domain shape used by a verification request
//!
//! these tests intentionally do not test cryptographic or base64url rules.
//! they only protect the backend independent request representation.

use domain_model::{
    Audience, CredentialProfileId, Did, EducationPolicyV1, EmploymentPolicyV1,
    IssuerDefinitionDigest, PolicyId, PolicyVersion, ProofProfileId, RequestId, RequestNonce,
    RequestVersion, VerificationPolicyV1, VerificationRequestV1, VerifierContextV1,
};

fn sample_request() -> VerificationRequestV1 {
    VerificationRequestV1 {
        version: RequestVersion::new("PPDIDZKP-REQUEST-V1").unwrap(),
        request_id: RequestId::new("request-001").unwrap(),
        verifier: VerifierContextV1 {
            did: Did::new("did:web:verifier.example").unwrap(),
            audience: Audience::new("https://verifier.example").unwrap(),
        },
        created_at: 1_786_387_200,
        expires_at: 1_786_387_500,
        verification_day: 20_675,
        nonce: RequestNonce::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap(),
        proof_profile: ProofProfileId::new("credx-bbs-v1").unwrap(),
        policy: VerificationPolicyV1 {
            policy_id: PolicyId::new("employment-eligibility-v1").unwrap(),
            policy_version: PolicyVersion::new(1),
            education: EducationPolicyV1 {
                credential_profile: CredentialProfileId::new("EducationCredentialV1").unwrap(),
                accepted_definition_digests: vec![
                    IssuerDefinitionDigest::new("education-definition").unwrap(),
                ],
                minimum_isced_level: 6,
                maximum_isced_level: 8,
            },
            employment: EmploymentPolicyV1 {
                credential_profile: CredentialProfileId::new("EmploymentIncomeCredentialV1")
                    .unwrap(),
                accepted_definition_digests: vec![
                    IssuerDefinitionDigest::new("employment-definition").unwrap(),
                ],
                minimum_annual_income_inr: 800_000,
            },
            require_same_holder_binding: true,
            require_current_validity: true,
        },
    }
}

#[test]
fn request_serializes_using_the_frozen_nested_shape() {
    let value = serde_json::to_value(sample_request()).unwrap();

    assert_eq!(value["version"], "PPDIDZKP-REQUEST-V1");

    assert_eq!(value["verifier"]["did"], "did:web:verifier.example");

    assert_eq!(value["verifier"]["audience"], "https://verifier.example");

    assert_eq!(
        value["policy"]["education"]["credential_profile"],
        "EducationCredentialV1"
    );

    assert_eq!(
        value["policy"]["employment"]["credential_profile"],
        "EmploymentIncomeCredentialV1"
    );

    assert_eq!(
        value["policy"]["employment"]["minimum_annual_income_inr"],
        800_000
    );

    assert!(value.get("verifier_did").is_none());
    assert!(value.get("audience").is_none());
}

#[test]
fn request_round_trips_through_json_without_semantic_loss() {
    let request = sample_request();

    let json = serde_json::to_string(&request).unwrap();

    let decoded = serde_json::from_str::<VerificationRequestV1>(&json).unwrap();

    assert_eq!(decoded, request);
}

#[test]
fn unknown_request_fields_are_rejected() {
    let request = sample_request();
    let mut value = serde_json::to_value(request).unwrap();

    value["unexpected_field"] = serde_json::json!(true);

    let json = serde_json::to_string(&value).unwrap();

    assert!(serde_json::from_str::<VerificationRequestV1>(&json).is_err());
}

#[test]
fn encoded_request_values_still_reject_blank_strings() {
    assert!(RequestNonce::new("   ").is_err());

    assert!(IssuerDefinitionDigest::new("\n\t").is_err());
}
