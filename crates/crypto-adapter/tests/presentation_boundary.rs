use credential_profiles::{
    education::{self, EducationCredentialData},
    employment_income::{self, EmploymentIncomeCredentialData},
};
use crypto_adapter::{
    CryptoAdapterError, HolderLinkSecret, blind_issue_education, blind_issue_employment,
    bootstrap_education_issuer, bootstrap_employment_issuer, compile_presentation_schema,
    create_compound_presentation, decode_presentation_bounded, finalize_blind_credential,
    prepare_education_blind_request, prepare_employment_blind_request, verify_decoded_presentation,
};
use domain_model::{
    Audience, CredentialProfileId, Did, EducationPolicyV1, EmploymentPolicyV1,
    IssuerDefinitionDigest, PolicyId, PolicyVersion, ProofProfileId, RequestId, RequestNonce,
    RequestVersion, VerificationPolicyV1, VerificationRequestV1, VerifierContextV1,
};

fn sample_request() -> VerificationRequestV1 {
    VerificationRequestV1 {
        version: RequestVersion::new(protocol::constants::REQUEST_VERSION).unwrap(),
        request_id: RequestId::new("presentation-boundary-request").unwrap(),
        verifier: VerifierContextV1 {
            did: Did::new("did:web:verifier.example").unwrap(),
            audience: Audience::new("https://verifier.example").unwrap(),
        },
        created_at: 1_786_387_200,
        expires_at: 1_786_387_500,
        verification_day: 20_675,
        nonce: RequestNonce::new(protocol::encode_request_nonce(&[0_u8; 32])).unwrap(),
        proof_profile: ProofProfileId::new(protocol::constants::PROOF_PROFILE).unwrap(),
        policy: VerificationPolicyV1 {
            policy_id: PolicyId::new("employment-eligibility-v1").unwrap(),
            policy_version: PolicyVersion::new(1),
            education: EducationPolicyV1 {
                credential_profile: CredentialProfileId::new(education::PROFILE_ID).unwrap(),
                accepted_definition_digests: vec![
                    IssuerDefinitionDigest::new(protocol::encode_issuer_definition_digest(
                        &[0x11; 32],
                    ))
                    .unwrap(),
                ],
                minimum_isced_level: 6,
                maximum_isced_level: 8,
            },
            employment: EmploymentPolicyV1 {
                credential_profile: CredentialProfileId::new(employment_income::PROFILE_ID)
                    .unwrap(),
                accepted_definition_digests: vec![
                    IssuerDefinitionDigest::new(protocol::encode_issuer_definition_digest(
                        &[0x22; 32],
                    ))
                    .unwrap(),
                ],
                minimum_annual_income_inr: 800_000,
            },
            require_same_holder_binding: true,
            require_current_validity: true,
        },
    }
}

#[test]
fn presentation_boundary_accepts_valid_and_recovers_from_hostile_inputs() {
    let request = sample_request();
    let (education_public, mut education_issuer) = bootstrap_education_issuer().unwrap();
    let (employment_public, mut employment_issuer) = bootstrap_employment_issuer().unwrap();
    let holder_secret = HolderLinkSecret::generate();

    let education_request =
        prepare_education_blind_request(&education_public, &holder_secret).unwrap();
    let (education_request, education_continuation) = education_request.into_parts();
    let education_response = blind_issue_education(
        &mut education_issuer,
        &education_request,
        "edu-boundary-001",
        &EducationCredentialData {
            isced_level: 6,
            degree_name: "B.Tech".to_owned(),
            field_of_study: "Computer Engineering".to_owned(),
            graduation_day: 20_300,
            valid_from_day: 20_454,
            valid_until_day: 20_818,
        },
    )
    .unwrap();
    let education = finalize_blind_credential(&education_response, education_continuation).unwrap();

    let employment_request =
        prepare_employment_blind_request(&employment_public, &holder_secret).unwrap();
    let (employment_request, employment_continuation) = employment_request.into_parts();
    let employment_response = blind_issue_employment(
        &mut employment_issuer,
        &employment_request,
        "emp-boundary-001",
        &EmploymentIncomeCredentialData {
            annual_income_inr: 1_200_000,
            employment_start_day: 20_500,
            valid_from_day: 20_454,
            valid_until_day: 20_818,
        },
    )
    .unwrap();
    let employment =
        finalize_blind_credential(&employment_response, employment_continuation).unwrap();

    let encoded = create_compound_presentation(
        &education,
        &employment,
        &education_public,
        &employment_public,
        &request,
    )
    .unwrap();
    let schema =
        compile_presentation_schema(&education_public, &employment_public, &request).unwrap();
    let valid = decode_presentation_bounded(
        protocol::constants::PRESENTATION_ENVELOPE_VERSION,
        protocol::constants::PROOF_PROFILE,
        &encoded,
        &schema,
    )
    .unwrap();
    verify_decoded_presentation(&valid, &schema, &request).unwrap();

    let oversized = "A".repeat(protocol::constants::MAX_PRESENTATION_BASE64URL_CHARS + 1);
    assert!(matches!(
        decode_presentation_bounded(
            protocol::constants::PRESENTATION_ENVELOPE_VERSION,
            protocol::constants::PROOF_PROFILE,
            &oversized,
            &schema,
        ),
        Err(CryptoAdapterError::PresentationTooLarge)
    ));

    let truncated = &encoded[..encoded.len() - 1];
    assert!(
        decode_presentation_bounded(
            protocol::constants::PRESENTATION_ENVELOPE_VERSION,
            protocol::constants::PROOF_PROFILE,
            truncated,
            &schema,
        )
        .is_err()
    );

    // A malformed dependency payload must not poison a later valid request.
    let valid_again = decode_presentation_bounded(
        protocol::constants::PRESENTATION_ENVELOPE_VERSION,
        protocol::constants::PROOF_PROFILE,
        &encoded,
        &schema,
    )
    .unwrap();
    verify_decoded_presentation(&valid_again, &schema, &request).unwrap();
}
