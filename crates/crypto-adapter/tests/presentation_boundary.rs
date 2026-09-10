use std::panic::{AssertUnwindSafe, catch_unwind};

use credx::{
    knox::bbs::BbsScheme,
    presentation::{Presentation, PresentationProofs},
};

use credential_profiles::{
    education::{self, EducationCredentialData},
    employment_income::{self, EmploymentIncomeCredentialData},
};

use crypto_adapter::{
    BbsCredential, BbsIssuerPublic, CompiledPresentationSchema, CryptoAdapterError,
    HolderLinkSecret, blind_issue_education, blind_issue_employment, bootstrap_education_issuer,
    bootstrap_employment_issuer, compile_presentation_schema, create_compound_presentation,
    decode_presentation_bounded, finalize_blind_credential, prepare_education_blind_request,
    prepare_employment_blind_request, verify_decoded_presentation,
};

use domain_model::{
    Audience, CredentialProfileId, Did, EducationPolicyV1, EmploymentPolicyV1,
    IssuerDefinitionDigest, PolicyId, PolicyVersion, ProofProfileId, RequestId, RequestNonce,
    RequestVersion, VerificationPolicyV1, VerificationRequestV1, VerifierContextV1,
};

struct Fixture {
    request: VerificationRequestV1,

    education_public: BbsIssuerPublic,

    employment_public: BbsIssuerPublic,

    education: BbsCredential,

    employment: BbsCredential,
}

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

fn fixture() -> Fixture {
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

    Fixture {
        request,
        education_public,
        employment_public,
        education,
        employment,
    }
}

fn compiled_schema(fixture: &Fixture) -> CompiledPresentationSchema {
    compile_presentation_schema(
        &fixture.education_public,
        &fixture.employment_public,
        &fixture.request,
    )
    .unwrap()
}

fn valid_presentation(fixture: &Fixture) -> String {
    create_compound_presentation(
        &fixture.education,
        &fixture.employment,
        &fixture.education_public,
        &fixture.employment_public,
        &fixture.request,
    )
    .unwrap()
}

fn verify_valid_again(fixture: &Fixture, schema: &CompiledPresentationSchema, valid: &str) {
    let decoded = decode_presentation_bounded(
        protocol::constants::PRESENTATION_ENVELOPE_VERSION,
        protocol::constants::PROOF_PROFILE,
        valid,
        schema,
    )
    .unwrap();

    verify_decoded_presentation(&decoded, schema, &fixture.request).unwrap();
}

fn assert_hostile_rejected_without_escape(
    fixture: &Fixture,
    schema: &CompiledPresentationSchema,
    valid: &str,
    hostile: &str,
) {
    let result = catch_unwind(AssertUnwindSafe(|| {
        decode_presentation_bounded(
            protocol::constants::PRESENTATION_ENVELOPE_VERSION,
            protocol::constants::PROOF_PROFILE,
            hostile,
            schema,
        )
    }));

    assert!(result.is_ok(), "dependency panic escaped crypto-adapter");

    if let Ok(decoded) = result.unwrap() {
        assert!(
            verify_decoded_presentation(&decoded, schema, &fixture.request,).is_err(),
            "hostile presentation unexpectedly verified"
        );
    }

    // Mandatory process-health assertion.
    verify_valid_again(fixture, schema, valid);
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }

    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[test]
fn valid_presentation_passes_boundary() {
    let fixture = fixture();

    let schema = compiled_schema(&fixture);

    let encoded = valid_presentation(&fixture);

    verify_valid_again(&fixture, &schema, &encoded);
}

#[test]
fn oversized_presentation_is_rejected_before_backend_decode() {
    let fixture = fixture();

    let schema = compiled_schema(&fixture);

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
}

#[test]
fn padded_or_whitespace_base64url_is_rejected() {
    let fixture = fixture();

    let schema = compiled_schema(&fixture);

    let valid = valid_presentation(&fixture);

    for hostile in [
        format!("{valid}="),
        format!(" {valid}"),
        format!("{valid}\n"),
    ] {
        assert!(matches!(
            decode_presentation_bounded(
                protocol::constants::PRESENTATION_ENVELOPE_VERSION,
                protocol::constants::PROOF_PROFILE,
                &hostile,
                &schema,
            ),
            Err(CryptoAdapterError::PresentationDeserializationFailed)
        ));

        verify_valid_again(&fixture, &schema, &valid);
    }
}

#[test]
fn unsupported_envelope_or_proof_profile_is_rejected_before_decode() {
    let fixture = fixture();

    let schema = compiled_schema(&fixture);

    let valid = valid_presentation(&fixture);

    assert!(matches!(
        decode_presentation_bounded(
            "PPDIDZKP-PRESENTATION-V2",
            protocol::constants::PROOF_PROFILE,
            &valid,
            &schema,
        ),
        Err(CryptoAdapterError::PresentationStructureInvalid)
    ));

    assert!(matches!(
        decode_presentation_bounded(
            protocol::constants::PRESENTATION_ENVELOPE_VERSION,
            "credx-bbs-v2",
            &valid,
            &schema,
        ),
        Err(CryptoAdapterError::PresentationStructureInvalid)
    ));

    verify_valid_again(&fixture, &schema, &valid);
}

#[test]
fn truncated_payload_does_not_escape_panic_boundary() {
    let fixture = fixture();

    let schema = compiled_schema(&fixture);

    let valid = valid_presentation(&fixture);

    let mut truncated = valid.clone();

    truncated.pop();

    assert_hostile_rejected_without_escape(&fixture, &schema, &valid, &truncated);
}

#[test]
fn bit_flipped_payload_does_not_escape_panic_boundary() {
    let fixture = fixture();

    let schema = compiled_schema(&fixture);

    let valid = valid_presentation(&fixture);

    let mut bytes = protocol::decode_base64url_no_pad("presentation", &valid).unwrap();

    let position = bytes.len() / 2;

    bytes[position] ^= 0x80;

    let hostile = protocol::encode_base64url_no_pad(&bytes);

    assert_hostile_rejected_without_escape(&fixture, &schema, &valid, &hostile);
}

#[test]
fn random_backend_payload_does_not_escape_panic_boundary() {
    let fixture = fixture();

    let schema = compiled_schema(&fixture);

    let valid = valid_presentation(&fixture);

    let hostile = protocol::encode_base64url_no_pad(&[0xA5_u8; 4096]);

    assert_hostile_rejected_without_escape(&fixture, &schema, &valid, &hostile);
}

#[test]
fn malformed_serialized_range_proof_is_contained_and_valid_followup_still_works() {
    let fixture = fixture();

    let schema = compiled_schema(&fixture);

    let valid = valid_presentation(&fixture);

    let mut presentation_bytes = protocol::decode_base64url_no_pad("presentation", &valid).unwrap();

    // This decode uses trusted bytes generated by our own prover.
    // The externally supplied path still goes exclusively through
    // decode_presentation_bounded().
    let backend_presentation: Presentation<BbsScheme> =
        serde_bare::from_slice(&presentation_bytes).unwrap();

    let serialized_range_proof = backend_presentation
        .proofs
        .values()
        .find_map(|proof| match proof {
            PresentationProofs::Range(range) => Some(serde_bare::to_vec(&range.proof).unwrap()),

            _ => None,
        })
        .expect("compound presentation must contain range proofs");

    let start = find_subslice(&presentation_bytes, &serialized_range_proof)
        .expect("serialized range proof must occur inside presentation");

    let end = start + serialized_range_proof.len();

    // Corrupt actual Bulletproof bytes, rather than merely
    // corrupting an unrelated envelope field.
    for index in (start..end).step_by(17) {
        presentation_bytes[index] ^= 0xA5;
    }

    let hostile = protocol::encode_base64url_no_pad(&presentation_bytes);

    assert_hostile_rejected_without_escape(&fixture, &schema, &valid, &hostile);
}
