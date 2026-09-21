use credential_profiles::{
    education::{self, EducationCredentialData},
    employment_income::{self, EmploymentIncomeCredentialData},
};

use crypto_adapter::{
    BbsCredential, BbsIssuerPublic, BbsIssuerSecretState, CryptoAdapterError, HolderLinkSecret,
    blind_issue_education, blind_issue_employment, bootstrap_education_issuer,
    bootstrap_employment_issuer, create_b7_revocation_checked_presentation,
    create_compound_presentation, create_revocation_checked_presentation,
    current_revocation_accumulator, finalize_blind_credential, prepare_education_blind_request,
    prepare_employment_blind_request, refresh_credential_revocation_witness, revoke_revocation_id,
    verify_b7_revocation_checked_presentation, verify_revocation_checked_presentation,
};

use domain_model::{
    Audience, CredentialProfileId, Did, EducationPolicyV1, EmploymentPolicyV1,
    IssuerDefinitionDigest, PolicyId, PolicyVersion, ProofProfileId, RequestId, RequestNonce,
    RequestVersion, RevocationStateEnvelopeV1, RevocationStateSignatureV1, RevocationStateV1,
    VerificationMethodId, VerificationPolicyV1, VerificationRequestB7V1, VerificationRequestV1,
    VerifierContextV1,
};

use protocol::constants::{REVOCATION_STATE_VERSION, SERVICE_SIGNATURE_ALGORITHM};

const VERIFICATION_DAY: i64 = 20_700;

fn definition_digest(byte: u8) -> IssuerDefinitionDigest {
    IssuerDefinitionDigest::new(protocol::encode_issuer_definition_digest(&[byte; 32])).unwrap()
}

fn request() -> VerificationRequestV1 {
    VerificationRequestV1 {
        version: RequestVersion::new(protocol::constants::REQUEST_VERSION).unwrap(),

        request_id: RequestId::new("m9-revocation-test").unwrap(),

        verifier: VerifierContextV1 {
            did: Did::new("did:web:verifier.example").unwrap(),

            audience: Audience::new("https://verifier.example").unwrap(),
        },

        created_at: VERIFICATION_DAY * 86_400,

        expires_at: VERIFICATION_DAY * 86_400 + 300,

        verification_day: VERIFICATION_DAY,

        nonce: RequestNonce::new(protocol::encode_request_nonce(&[0x55; 32])).unwrap(),

        proof_profile: ProofProfileId::new(protocol::constants::PROOF_PROFILE).unwrap(),

        policy: VerificationPolicyV1 {
            policy_id: PolicyId::new("employment-eligibility-v1").unwrap(),

            policy_version: PolicyVersion::new(1),

            education: EducationPolicyV1 {
                credential_profile: CredentialProfileId::new(education::PROFILE_ID).unwrap(),

                accepted_definition_digests: vec![definition_digest(0x11)],

                minimum_isced_level: 6,

                maximum_isced_level: 8,
            },

            employment: EmploymentPolicyV1 {
                credential_profile: CredentialProfileId::new(employment_income::PROFILE_ID)
                    .unwrap(),

                accepted_definition_digests: vec![definition_digest(0x22)],

                minimum_annual_income_inr: 800_000,
            },

            require_same_holder_binding: true,

            require_current_validity: true,
        },
    }
}

fn b7_request() -> VerificationRequestB7V1 {
    VerificationRequestB7V1 {
        version: RequestVersion::new(protocol::constants::REQUEST_B7_VERSION).unwrap(),
        proof_profile: ProofProfileId::new(protocol::constants::B7_PROOF_PROFILE).unwrap(),
        base_request: request(),
        non_revocation_required: true,
        maximum_state_age_seconds: 3_600,
    }
}

fn issue_education(
    public: &BbsIssuerPublic,
    issuer: &mut BbsIssuerSecretState,
    holder: &HolderLinkSecret,
    revocation_id: &str,
) -> BbsCredential {
    let prepared = prepare_education_blind_request(public, holder).unwrap();

    let (request, continuation) = prepared.into_parts();

    let response = blind_issue_education(
        issuer,
        &request,
        revocation_id,
        &EducationCredentialData {
            isced_level: 6,

            degree_name: "B.Tech".to_owned(),

            field_of_study: "Computer Engineering".to_owned(),

            graduation_day: VERIFICATION_DAY - 500,

            valid_from_day: VERIFICATION_DAY - 30,

            valid_until_day: VERIFICATION_DAY + 365,
        },
    )
    .unwrap();

    finalize_blind_credential(&response, continuation).unwrap()
}

fn issue_employment(
    public: &BbsIssuerPublic,
    issuer: &mut BbsIssuerSecretState,
    holder: &HolderLinkSecret,
    revocation_id: &str,
) -> BbsCredential {
    let prepared = prepare_employment_blind_request(public, holder).unwrap();

    let (request, continuation) = prepared.into_parts();

    let response = blind_issue_employment(
        issuer,
        &request,
        revocation_id,
        &EmploymentIncomeCredentialData {
            annual_income_inr: 1_200_000,

            employment_start_day: VERIFICATION_DAY - 100,

            valid_from_day: VERIFICATION_DAY - 30,

            valid_until_day: VERIFICATION_DAY + 365,
        },
    )
    .unwrap();

    finalize_blind_credential(&response, continuation).unwrap()
}

fn state(
    definition_digest: IssuerDefinitionDigest,
    sequence_number: i64,
    accumulator: String,
    label: &str,
) -> RevocationStateEnvelopeV1 {
    let method =
        VerificationMethodId::new(format!("did:web:{label}.example#credential-definition-key"))
            .unwrap();

    let body = RevocationStateV1 {
        version: REVOCATION_STATE_VERSION.to_owned(),

        issuer_definition_digest: definition_digest,

        sequence_number,

        updated_at: VERIFICATION_DAY * 86_400,

        accumulator,

        signature_verification_method: method,
    };

    let digest = protocol::revocation_state_digest(&body).unwrap();

    // Crypto-adapter does not authenticate service signatures.
    // issuer-definition tests cover that boundary independently.
    RevocationStateEnvelopeV1 {
        state: body,

        state_digest: digest.to_base64url(),

        signature: RevocationStateSignatureV1 {
            algorithm: SERVICE_SIGNATURE_ALGORITHM.to_owned(),

            value: protocol::encode_base64url_no_pad(&[0_u8; 64]),
        },
    }
}

#[test]
fn active_credentials_satisfy_b7_non_revocation_relation() {
    let (education_public, mut education_issuer) = bootstrap_education_issuer().unwrap();

    let (employment_public, mut employment_issuer) = bootstrap_employment_issuer().unwrap();

    let holder = HolderLinkSecret::generate();

    let education = issue_education(
        &education_public,
        &mut education_issuer,
        &holder,
        "EDU0000000000001",
    );

    let employment = issue_employment(
        &employment_public,
        &mut employment_issuer,
        &holder,
        "EMP0000000000001",
    );

    let request = request();

    let education_state = state(
        definition_digest(0x11),
        0,
        current_revocation_accumulator(&education_issuer),
        "university",
    );

    let employment_state = state(
        definition_digest(0x22),
        0,
        current_revocation_accumulator(&employment_issuer),
        "employer",
    );

    let presentation = create_revocation_checked_presentation(
        &education,
        &employment,
        &education_public,
        &employment_public,
        &request,
        &education_state,
        &employment_state,
    )
    .unwrap();

    verify_revocation_checked_presentation(
        &presentation,
        &education_public,
        &employment_public,
        &request,
        &education_state,
        &employment_state,
    )
    .unwrap();
}

#[test]
fn signed_b7_request_and_presentation_envelope_round_trip_separately_from_b5() {
    let (education_public, mut education_issuer) = bootstrap_education_issuer().unwrap();
    let (employment_public, mut employment_issuer) = bootstrap_employment_issuer().unwrap();
    let holder = HolderLinkSecret::generate();
    let education = issue_education(
        &education_public,
        &mut education_issuer,
        &holder,
        "EDU0000000000001",
    );
    let employment = issue_employment(
        &employment_public,
        &mut employment_issuer,
        &holder,
        "EMP0000000000001",
    );
    let request = b7_request();
    let education_state = state(
        definition_digest(0x11),
        1,
        current_revocation_accumulator(&education_issuer),
        "university",
    );
    let employment_state = state(
        definition_digest(0x22),
        1,
        current_revocation_accumulator(&employment_issuer),
        "employer",
    );

    let envelope = create_b7_revocation_checked_presentation(
        &education,
        &employment,
        &education_public,
        &employment_public,
        &request,
        &education_state,
        &employment_state,
    )
    .unwrap();

    assert_eq!(
        envelope.version,
        protocol::constants::B7_PRESENTATION_ENVELOPE_VERSION
    );
    assert_eq!(
        envelope.proof_profile.as_str(),
        protocol::constants::B7_PROOF_PROFILE
    );
    assert_eq!(
        envelope.request_digest,
        protocol::request_digest_b7_v1(&request)
            .unwrap()
            .to_base64url()
    );
    verify_b7_revocation_checked_presentation(
        &envelope,
        &education_public,
        &employment_public,
        &request,
        &education_state,
        &employment_state,
    )
    .unwrap();

    let mut weakened_request = request;
    weakened_request.maximum_state_age_seconds = 86_400;
    assert!(
        verify_b7_revocation_checked_presentation(
            &envelope,
            &education_public,
            &employment_public,
            &weakened_request,
            &education_state,
            &employment_state,
        )
        .is_err()
    );
}

#[test]
fn active_credential_can_refresh_after_another_credential_is_revoked() {
    let (education_public, mut education_issuer) = bootstrap_education_issuer().unwrap();

    let (employment_public, mut employment_issuer) = bootstrap_employment_issuer().unwrap();

    let holder = HolderLinkSecret::generate();

    let mut education = issue_education(
        &education_public,
        &mut education_issuer,
        &holder,
        "EDU0000000000001",
    );

    // A second credential exists in the same issuer registry.
    let other_holder = HolderLinkSecret::generate();

    let _other = issue_education(
        &education_public,
        &mut education_issuer,
        &other_holder,
        "EDU0000000000002",
    );

    let employment = issue_employment(
        &employment_public,
        &mut employment_issuer,
        &holder,
        "EMP0000000000001",
    );

    // Revoke the other credential.
    // This rotates the accumulator and makes education's
    // old witness stale, but education itself remains active.
    revoke_revocation_id(&mut education_issuer, "EDU0000000000002").unwrap();

    refresh_credential_revocation_witness(&mut education, &education_issuer).unwrap();

    let request = request();

    let education_state = state(
        definition_digest(0x11),
        1,
        current_revocation_accumulator(&education_issuer),
        "university",
    );

    let employment_state = state(
        definition_digest(0x22),
        0,
        current_revocation_accumulator(&employment_issuer),
        "employer",
    );

    let presentation = create_revocation_checked_presentation(
        &education,
        &employment,
        &education_public,
        &employment_public,
        &request,
        &education_state,
        &employment_state,
    )
    .unwrap();

    verify_revocation_checked_presentation(
        &presentation,
        &education_public,
        &employment_public,
        &request,
        &education_state,
        &employment_state,
    )
    .unwrap();
}

#[test]
fn revoked_credential_cannot_refresh_or_create_current_b7_proof() {
    let (education_public, mut education_issuer) = bootstrap_education_issuer().unwrap();

    let (employment_public, mut employment_issuer) = bootstrap_employment_issuer().unwrap();

    let holder = HolderLinkSecret::generate();

    let mut education = issue_education(
        &education_public,
        &mut education_issuer,
        &holder,
        "EDU0000000000001",
    );

    let employment = issue_employment(
        &employment_public,
        &mut employment_issuer,
        &holder,
        "EMP0000000000001",
    );

    revoke_revocation_id(&mut education_issuer, "EDU0000000000001").unwrap();

    assert_eq!(
        refresh_credential_revocation_witness(&mut education, &education_issuer,).unwrap_err(),
        CryptoAdapterError::CredentialRevoked,
    );

    let education_state = state(
        definition_digest(0x11),
        1,
        current_revocation_accumulator(&education_issuer),
        "university",
    );

    let employment_state = state(
        definition_digest(0x22),
        0,
        current_revocation_accumulator(&employment_issuer),
        "employer",
    );

    assert!(
        create_revocation_checked_presentation(
            &education,
            &employment,
            &education_public,
            &employment_public,
            &request(),
            &education_state,
            &employment_state,
        )
        .is_err()
    );
}

#[test]
fn proof_under_old_state_cannot_verify_under_new_revocation_state() {
    let (education_public, mut education_issuer) = bootstrap_education_issuer().unwrap();

    let (employment_public, mut employment_issuer) = bootstrap_employment_issuer().unwrap();

    let holder = HolderLinkSecret::generate();

    let education = issue_education(
        &education_public,
        &mut education_issuer,
        &holder,
        "EDU0000000000001",
    );

    let employment = issue_employment(
        &employment_public,
        &mut employment_issuer,
        &holder,
        "EMP0000000000001",
    );

    let request = request();

    let old_education_state = state(
        definition_digest(0x11),
        0,
        current_revocation_accumulator(&education_issuer),
        "university",
    );

    let employment_state = state(
        definition_digest(0x22),
        0,
        current_revocation_accumulator(&employment_issuer),
        "employer",
    );

    let old_proof = create_revocation_checked_presentation(
        &education,
        &employment,
        &education_public,
        &employment_public,
        &request,
        &old_education_state,
        &employment_state,
    )
    .unwrap();

    revoke_revocation_id(&mut education_issuer, "EDU0000000000001").unwrap();

    let new_education_state = state(
        definition_digest(0x11),
        1,
        current_revocation_accumulator(&education_issuer),
        "university",
    );

    assert!(
        verify_revocation_checked_presentation(
            &old_proof,
            &education_public,
            &employment_public,
            &request,
            &new_education_state,
            &employment_state,
        )
        .is_err()
    );
}

#[test]
fn b7_is_distinct_from_frozen_b5_relation() {
    let (education_public, mut education_issuer) = bootstrap_education_issuer().unwrap();

    let (employment_public, mut employment_issuer) = bootstrap_employment_issuer().unwrap();

    let holder = HolderLinkSecret::generate();

    let education = issue_education(
        &education_public,
        &mut education_issuer,
        &holder,
        "EDU0000000000001",
    );

    let employment = issue_employment(
        &employment_public,
        &mut employment_issuer,
        &holder,
        "EMP0000000000001",
    );

    let request = request();

    let b5 = create_compound_presentation(
        &education,
        &employment,
        &education_public,
        &employment_public,
        &request,
    )
    .unwrap();

    let b7 = create_revocation_checked_presentation(
        &education,
        &employment,
        &education_public,
        &employment_public,
        &request,
        &state(
            definition_digest(0x11),
            0,
            current_revocation_accumulator(&education_issuer),
            "university",
        ),
        &state(
            definition_digest(0x22),
            0,
            current_revocation_accumulator(&employment_issuer),
            "employer",
        ),
    )
    .unwrap();

    assert_ne!(b5, b7,);

    assert!(
        protocol::decode_base64url_no_pad("b7", &b7,).unwrap().len()
            > protocol::decode_base64url_no_pad("b5", &b5,).unwrap().len()
    );
}
