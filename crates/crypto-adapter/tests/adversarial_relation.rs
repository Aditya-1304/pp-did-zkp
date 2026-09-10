use credential_profiles::{
    education::{self, EducationCredentialData},
    employment_income::{self, EmploymentIncomeCredentialData},
};

use crypto_adapter::{
    BbsCredential, BbsIssuerPublic, BbsIssuerSecretState, HolderLinkSecret, blind_issue_education,
    blind_issue_employment, bootstrap_education_issuer, bootstrap_employment_issuer,
    compile_presentation_schema, create_compound_presentation, decode_presentation_bounded,
    finalize_blind_credential, prepare_education_blind_request, prepare_employment_blind_request,
    verify_decoded_presentation,
};

use domain_model::{
    Audience, CredentialProfileId, Did, EducationPolicyV1, EmploymentPolicyV1,
    IssuerDefinitionDigest, PolicyId, PolicyVersion, ProofProfileId, RequestId, RequestNonce,
    RequestVersion, VerificationPolicyV1, VerificationRequestV1, VerifierContextV1,
};

const VERIFICATION_DAY: i64 = 20_675;

const VALID_FROM_DAY: i64 = 20_454;

const VALID_UNTIL_DAY: i64 = 20_818;

struct ValidPair {
    education_public: BbsIssuerPublic,

    employment_public: BbsIssuerPublic,

    education: BbsCredential,

    employment: BbsCredential,

    request: VerificationRequestV1,
}

fn definition_digest(byte: u8) -> IssuerDefinitionDigest {
    IssuerDefinitionDigest::new(protocol::encode_issuer_definition_digest(&[byte; 32])).unwrap()
}

fn request(request_id: &str, nonce_byte: u8) -> VerificationRequestV1 {
    VerificationRequestV1 {
        version: RequestVersion::new(protocol::constants::REQUEST_VERSION).unwrap(),

        request_id: RequestId::new(request_id).unwrap(),

        verifier: VerifierContextV1 {
            did: Did::new("did:web:verifier.example").unwrap(),

            audience: Audience::new("https://verifier.example").unwrap(),
        },

        created_at: 1_786_387_200,

        expires_at: 1_786_387_500,

        verification_day: VERIFICATION_DAY,

        nonce: RequestNonce::new(protocol::encode_request_nonce(&[nonce_byte; 32])).unwrap(),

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

fn issue_education(
    public: &BbsIssuerPublic,
    issuer: &mut BbsIssuerSecretState,
    holder_secret: &HolderLinkSecret,
    revocation_id: &str,
    isced_level: i64,
    valid_from_day: i64,
    valid_until_day: i64,
) -> BbsCredential {
    let prepared = prepare_education_blind_request(public, holder_secret).unwrap();

    let (blind_request, continuation) = prepared.into_parts();

    let response = blind_issue_education(
        issuer,
        &blind_request,
        revocation_id,
        &EducationCredentialData {
            isced_level,

            degree_name: "B.Tech".to_owned(),

            field_of_study: "Computer Engineering".to_owned(),

            graduation_day: 20_300,

            valid_from_day,

            valid_until_day,
        },
    )
    .unwrap();

    finalize_blind_credential(&response, continuation).unwrap()
}

fn issue_employment(
    public: &BbsIssuerPublic,
    issuer: &mut BbsIssuerSecretState,
    holder_secret: &HolderLinkSecret,
    revocation_id: &str,
    income: i64,
    valid_from_day: i64,
    valid_until_day: i64,
) -> BbsCredential {
    let prepared = prepare_employment_blind_request(public, holder_secret).unwrap();

    let (blind_request, continuation) = prepared.into_parts();

    let response = blind_issue_employment(
        issuer,
        &blind_request,
        revocation_id,
        &EmploymentIncomeCredentialData {
            annual_income_inr: income,

            employment_start_day: 20_500,

            valid_from_day,

            valid_until_day,
        },
    )
    .unwrap();

    finalize_blind_credential(&response, continuation).unwrap()
}

fn valid_pair() -> ValidPair {
    let (education_public, mut education_issuer) = bootstrap_education_issuer().unwrap();

    let (employment_public, mut employment_issuer) = bootstrap_employment_issuer().unwrap();

    let holder_secret = HolderLinkSecret::generate();

    let education = issue_education(
        &education_public,
        &mut education_issuer,
        &holder_secret,
        "edu-adversarial-valid",
        6,
        VALID_FROM_DAY,
        VALID_UNTIL_DAY,
    );

    let employment = issue_employment(
        &employment_public,
        &mut employment_issuer,
        &holder_secret,
        "emp-adversarial-valid",
        1_200_000,
        VALID_FROM_DAY,
        VALID_UNTIL_DAY,
    );

    ValidPair {
        education_public,

        employment_public,

        education,

        employment,

        request: request("adversarial-valid", 0x44),
    }
}

fn valid_presentation(pair: &ValidPair) -> String {
    create_compound_presentation(
        &pair.education,
        &pair.employment,
        &pair.education_public,
        &pair.employment_public,
        &pair.request,
    )
    .unwrap()
}

fn assert_verifies(
    encoded: &str,
    education_public: &BbsIssuerPublic,
    employment_public: &BbsIssuerPublic,
    request: &VerificationRequestV1,
) {
    let schema = compile_presentation_schema(education_public, employment_public, request).unwrap();

    let decoded = decode_presentation_bounded(
        protocol::constants::PRESENTATION_ENVELOPE_VERSION,
        protocol::constants::PROOF_PROFILE,
        encoded,
        &schema,
    )
    .unwrap();

    verify_decoded_presentation(&decoded, &schema, request).unwrap();
}

fn assert_old_proof_rejected(
    pair: &ValidPair,
    encoded: &str,
    changed_request: &VerificationRequestV1,
) {
    let schema = compile_presentation_schema(
        &pair.education_public,
        &pair.employment_public,
        changed_request,
    )
    .unwrap();

    let decoded = decode_presentation_bounded(
        protocol::constants::PRESENTATION_ENVELOPE_VERSION,
        protocol::constants::PROOF_PROFILE,
        encoded,
        &schema,
    )
    .unwrap();

    assert!(verify_decoded_presentation(&decoded, &schema, changed_request,).is_err());
}

#[test]
fn valid_compound_relation_succeeds() {
    let pair = valid_pair();

    let presentation = valid_presentation(&pair);

    assert_verifies(
        &presentation,
        &pair.education_public,
        &pair.employment_public,
        &pair.request,
    );
}

#[test]
fn different_hidden_holder_secrets_cannot_satisfy_equality() {
    let (education_public, mut education_issuer) = bootstrap_education_issuer().unwrap();

    let (employment_public, mut employment_issuer) = bootstrap_employment_issuer().unwrap();

    let education_secret = HolderLinkSecret::generate();

    let employment_secret = HolderLinkSecret::generate();

    let education = issue_education(
        &education_public,
        &mut education_issuer,
        &education_secret,
        "edu-different-secret",
        6,
        VALID_FROM_DAY,
        VALID_UNTIL_DAY,
    );

    let employment = issue_employment(
        &employment_public,
        &mut employment_issuer,
        &employment_secret,
        "emp-different-secret",
        1_200_000,
        VALID_FROM_DAY,
        VALID_UNTIL_DAY,
    );

    assert!(
        create_compound_presentation(
            &education,
            &employment,
            &education_public,
            &employment_public,
            &request("different-holder-secret", 0x45,),
        )
        .is_err()
    );
}

#[test]
fn isced_below_policy_is_rejected() {
    let (education_public, mut education_issuer) = bootstrap_education_issuer().unwrap();

    let (employment_public, mut employment_issuer) = bootstrap_employment_issuer().unwrap();

    let holder_secret = HolderLinkSecret::generate();

    let education = issue_education(
        &education_public,
        &mut education_issuer,
        &holder_secret,
        "edu-low-isced",
        5,
        VALID_FROM_DAY,
        VALID_UNTIL_DAY,
    );

    let employment = issue_employment(
        &employment_public,
        &mut employment_issuer,
        &holder_secret,
        "emp-low-isced",
        1_200_000,
        VALID_FROM_DAY,
        VALID_UNTIL_DAY,
    );

    assert!(
        create_compound_presentation(
            &education,
            &employment,
            &education_public,
            &employment_public,
            &request("low-isced", 0x46,),
        )
        .is_err()
    );
}

#[test]
fn income_below_policy_is_rejected() {
    let (education_public, mut education_issuer) = bootstrap_education_issuer().unwrap();

    let (employment_public, mut employment_issuer) = bootstrap_employment_issuer().unwrap();

    let holder_secret = HolderLinkSecret::generate();

    let education = issue_education(
        &education_public,
        &mut education_issuer,
        &holder_secret,
        "edu-low-income",
        6,
        VALID_FROM_DAY,
        VALID_UNTIL_DAY,
    );

    let employment = issue_employment(
        &employment_public,
        &mut employment_issuer,
        &holder_secret,
        "emp-low-income",
        600_000,
        VALID_FROM_DAY,
        VALID_UNTIL_DAY,
    );

    assert!(
        create_compound_presentation(
            &education,
            &employment,
            &education_public,
            &employment_public,
            &request("low-income", 0x47,),
        )
        .is_err()
    );
}

#[test]
fn expired_education_credential_is_rejected() {
    let (education_public, mut education_issuer) = bootstrap_education_issuer().unwrap();

    let (employment_public, mut employment_issuer) = bootstrap_employment_issuer().unwrap();

    let holder_secret = HolderLinkSecret::generate();

    let education = issue_education(
        &education_public,
        &mut education_issuer,
        &holder_secret,
        "edu-expired",
        6,
        VALID_FROM_DAY,
        VERIFICATION_DAY - 1,
    );

    let employment = issue_employment(
        &employment_public,
        &mut employment_issuer,
        &holder_secret,
        "emp-edu-expired",
        1_200_000,
        VALID_FROM_DAY,
        VALID_UNTIL_DAY,
    );

    assert!(
        create_compound_presentation(
            &education,
            &employment,
            &education_public,
            &employment_public,
            &request("expired-education", 0x48,),
        )
        .is_err()
    );
}

#[test]
fn not_yet_valid_employment_credential_is_rejected() {
    let (education_public, mut education_issuer) = bootstrap_education_issuer().unwrap();

    let (employment_public, mut employment_issuer) = bootstrap_employment_issuer().unwrap();

    let holder_secret = HolderLinkSecret::generate();

    let education = issue_education(
        &education_public,
        &mut education_issuer,
        &holder_secret,
        "edu-future-employment",
        6,
        VALID_FROM_DAY,
        VALID_UNTIL_DAY,
    );

    let employment = issue_employment(
        &employment_public,
        &mut employment_issuer,
        &holder_secret,
        "emp-future",
        1_200_000,
        VERIFICATION_DAY + 1,
        VALID_UNTIL_DAY,
    );

    assert!(
        create_compound_presentation(
            &education,
            &employment,
            &education_public,
            &employment_public,
            &request("future-employment", 0x49,),
        )
        .is_err()
    );
}

#[test]
fn existing_proof_cannot_be_reused_after_request_mutation() {
    let pair = valid_pair();

    let presentation = valid_presentation(&pair);

    let mut changed = pair.request.clone();

    changed.nonce = RequestNonce::new(protocol::encode_request_nonce(&[0x90; 32])).unwrap();

    assert_old_proof_rejected(&pair, &presentation, &changed);

    let mut changed = pair.request.clone();

    changed.verifier.audience = Audience::new("https://different-verifier.example").unwrap();

    assert_old_proof_rejected(&pair, &presentation, &changed);

    let mut changed = pair.request.clone();

    // Still below the credential's actual 1.2M income.
    // Rejection therefore demonstrates request binding,
    // rather than simply an unsatisfied predicate.
    changed.policy.employment.minimum_annual_income_inr = 900_000;

    assert_old_proof_rejected(&pair, &presentation, &changed);

    let mut changed = pair.request.clone();

    // Credential remains valid on this day.
    changed.verification_day += 1;

    assert_old_proof_rejected(&pair, &presentation, &changed);

    let mut changed = pair.request.clone();

    changed.policy.policy_id = PolicyId::new("different-policy-v1").unwrap();

    assert_old_proof_rejected(&pair, &presentation, &changed);

    let mut changed = pair.request.clone();

    changed.policy.policy_version = PolicyVersion::new(2);

    assert_old_proof_rejected(&pair, &presentation, &changed);

    let mut changed = pair.request.clone();

    changed.policy.education.accepted_definition_digests[0] = definition_digest(0x61);

    assert_old_proof_rejected(&pair, &presentation, &changed);

    let mut changed = pair.request.clone();

    changed.policy.employment.accepted_definition_digests[0] = definition_digest(0x62);

    assert_old_proof_rejected(&pair, &presentation, &changed);
}

#[test]
fn wrong_education_or_employment_public_definition_rejects_existing_proof() {
    let pair = valid_pair();

    let presentation = valid_presentation(&pair);

    let (fake_education_public, _fake_education_issuer) = bootstrap_education_issuer().unwrap();

    let fake_education_schema = compile_presentation_schema(
        &fake_education_public,
        &pair.employment_public,
        &pair.request,
    )
    .unwrap();

    let decoded = decode_presentation_bounded(
        protocol::constants::PRESENTATION_ENVELOPE_VERSION,
        protocol::constants::PROOF_PROFILE,
        &presentation,
        &fake_education_schema,
    )
    .unwrap();

    assert!(verify_decoded_presentation(&decoded, &fake_education_schema, &pair.request,).is_err());

    let (fake_employment_public, _fake_employment_issuer) = bootstrap_employment_issuer().unwrap();

    let fake_employment_schema = compile_presentation_schema(
        &pair.education_public,
        &fake_employment_public,
        &pair.request,
    )
    .unwrap();

    let decoded = decode_presentation_bounded(
        protocol::constants::PRESENTATION_ENVELOPE_VERSION,
        protocol::constants::PROOF_PROFILE,
        &presentation,
        &fake_employment_schema,
    )
    .unwrap();

    assert!(
        verify_decoded_presentation(&decoded, &fake_employment_schema, &pair.request,).is_err()
    );
}

#[test]
fn issuer_public_json_round_trip_preserves_proof_verification() {
    let pair = valid_pair();

    let presentation = valid_presentation(&pair);

    let education_json = pair.education_public.to_json_value().unwrap();

    let employment_json = pair.employment_public.to_json_value().unwrap();

    let education_roundtrip = BbsIssuerPublic::from_json_value(&education_json).unwrap();

    let employment_roundtrip = BbsIssuerPublic::from_json_value(&employment_json).unwrap();

    assert_verifies(
        &presentation,
        &education_roundtrip,
        &employment_roundtrip,
        &pair.request,
    );
}

#[test]
fn fresh_presentation_sessions_produce_different_wire_bytes() {
    let pair = valid_pair();

    let first = valid_presentation(&pair);

    let second_request = request("adversarial-fresh-session", 0x91);

    let second = create_compound_presentation(
        &pair.education,
        &pair.employment,
        &pair.education_public,
        &pair.employment_public,
        &second_request,
    )
    .unwrap();

    assert_ne!(
        first, second,
        "fresh presentation sessions must not serialize identically"
    );

    assert_verifies(
        &first,
        &pair.education_public,
        &pair.employment_public,
        &pair.request,
    );

    assert_verifies(
        &second,
        &pair.education_public,
        &pair.employment_public,
        &second_request,
    );
}
