//! milestone-1 acceptance test for independent schema reconstruction
//!
//! this test deliberately reconstructs the exact same presentation schema in
//! two fresh operating-system processes rather than calling the compiler twice
//! inside one rust process.
//!
//! the issuer schemas are built independently here instead of importing private
//! adapter test helpers. this avoids making the acceptance test accidentally
//! depend on the same helper implementation it is supposed to validate.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::{SystemTime, UNIX_EPOCH},
};

use credx::{
    claim::{ClaimType, ClaimValidator},
    credential::{ClaimSchema, CredentialSchema},
    issuer::Issuer,
    knox::bbs::BbsScheme,
};

use credential_profiles::{education, employment_income};

use domain_model::{
    Audience, CredentialProfileId, Did, EducationPolicyV1, EmploymentPolicyV1,
    IssuerDefinitionDigest, PolicyId, PolicyVersion, ProofProfileId, RequestId, RequestNonce,
    RequestVersion, VerificationPolicyV1, VerificationRequestV1, VerifierContextV1,
};

use protocol::{
    CORE_STATEMENT_COUNT, EQ_HOLDER_LINK_SECRET, RangeLogicalName, SIG_EDUCATION, SIG_EMPLOYMENT,
    encode_issuer_definition_digest, encode_request_nonce, presentation_schema_id,
};

use protocol::constants::{REQUEST_NONCE_BYTES, REQUEST_VERSION};

fn number_range(min: i64, max: i64) -> ClaimValidator {
    ClaimValidator::Range {
        min: Some(isize::try_from(min).unwrap()),

        max: Some(isize::try_from(max).unwrap()),
    }
}

fn claim(
    label: &str,
    claim_type: ClaimType,
    print_friendly: bool,
    validators: Vec<ClaimValidator>,
) -> ClaimSchema {
    ClaimSchema {
        claim_type,
        label: label.to_owned(),
        print_friendly,
        validators,
    }
}

fn education_schema() -> CredentialSchema {
    CredentialSchema::new(
        Some(education::PROFILE_ID),
        Some("milestone-1 independent reconstruction education fixture"),
        &education::BLIND_CLAIM_LABELS,
        &[
            claim(
                education::CLAIM_LABELS[0],
                ClaimType::Revocation,
                false,
                vec![],
            ),
            claim(education::CLAIM_LABELS[1], ClaimType::Scalar, false, vec![]),
            claim(
                education::CLAIM_LABELS[2],
                ClaimType::Number,
                true,
                vec![number_range(
                    education::ISCED_LEVEL_MIN,
                    education::ISCED_LEVEL_MAX,
                )],
            ),
            claim(education::CLAIM_LABELS[3], ClaimType::Hashed, true, vec![]),
            claim(education::CLAIM_LABELS[4], ClaimType::Hashed, true, vec![]),
            claim(
                education::CLAIM_LABELS[5],
                ClaimType::Number,
                true,
                vec![number_range(
                    education::EPOCH_DAY_MIN,
                    education::EPOCH_DAY_MAX,
                )],
            ),
            claim(
                education::CLAIM_LABELS[6],
                ClaimType::Number,
                true,
                vec![number_range(
                    education::EPOCH_DAY_MIN,
                    education::EPOCH_DAY_MAX,
                )],
            ),
            claim(
                education::CLAIM_LABELS[7],
                ClaimType::Number,
                true,
                vec![number_range(
                    education::EPOCH_DAY_MIN,
                    education::EPOCH_DAY_MAX,
                )],
            ),
        ],
    )
    .unwrap()
}

fn employment_schema() -> CredentialSchema {
    CredentialSchema::new(
        Some(employment_income::PROFILE_ID),
        Some("milestone-1 independent reconstruction employment fixture"),
        &employment_income::BLIND_CLAIM_LABELS,
        &[
            claim(
                employment_income::CLAIM_LABELS[0],
                ClaimType::Revocation,
                false,
                vec![],
            ),
            claim(
                employment_income::CLAIM_LABELS[1],
                ClaimType::Scalar,
                false,
                vec![],
            ),
            claim(
                employment_income::CLAIM_LABELS[2],
                ClaimType::Number,
                true,
                vec![number_range(
                    employment_income::ANNUAL_INCOME_INR_MIN,
                    employment_income::ANNUAL_INCOME_INR_MAX,
                )],
            ),
            claim(
                employment_income::CLAIM_LABELS[3],
                ClaimType::Number,
                true,
                vec![number_range(
                    employment_income::EPOCH_DAY_MIN,
                    employment_income::EPOCH_DAY_MAX,
                )],
            ),
            claim(
                employment_income::CLAIM_LABELS[4],
                ClaimType::Number,
                true,
                vec![number_range(
                    employment_income::EPOCH_DAY_MIN,
                    employment_income::EPOCH_DAY_MAX,
                )],
            ),
            claim(
                employment_income::CLAIM_LABELS[5],
                ClaimType::Number,
                true,
                vec![number_range(
                    employment_income::EPOCH_DAY_MIN,
                    employment_income::EPOCH_DAY_MAX,
                )],
            ),
        ],
    )
    .unwrap()
}

fn definition_digest(byte: u8) -> IssuerDefinitionDigest {
    IssuerDefinitionDigest::new(encode_issuer_definition_digest(&[byte; 32])).unwrap()
}

fn sample_request() -> VerificationRequestV1 {
    VerificationRequestV1 {
        version: RequestVersion::new(REQUEST_VERSION).unwrap(),

        request_id: RequestId::new("milestone-1-request-001").unwrap(),

        verifier: VerifierContextV1 {
            did: Did::new("did:web:verifier.example").unwrap(),

            audience: Audience::new("https://verifier.example").unwrap(),
        },

        created_at: 1_786_387_200,
        expires_at: 1_786_387_500,
        verification_day: 20_675,

        nonce: RequestNonce::new(encode_request_nonce(&[0_u8; REQUEST_NONCE_BYTES])).unwrap(),

        proof_profile: ProofProfileId::new("credx-bbs-v1").unwrap(),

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

fn temp_directory() -> PathBuf {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();

    env::temp_dir().join(format!(
        "ppdidzkp-milestone1-{}-{timestamp}",
        std::process::id(),
    ))
}

fn run_probe(probe: &Path, request: &Path, education: &Path, employment: &Path) -> Output {
    Command::new(probe)
        .arg(request)
        .arg(education)
        .arg(employment)
        .output()
        .unwrap()
}

fn successful_stdout(output: Output) -> String {
    assert!(
        output.status.success(),
        "probe failed:\n{}",
        String::from_utf8_lossy(&output.stderr,)
    );

    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn same_inputs_reconstruct_identical_schema_in_independent_processes() {
    let directory = temp_directory();

    fs::create_dir_all(&directory).unwrap();

    let request = sample_request();

    let education_schema = education_schema();

    let employment_schema = employment_schema();

    let (education_public, _education_secret) = Issuer::<BbsScheme>::new(&education_schema);

    let (employment_public, _employment_secret) = Issuer::<BbsScheme>::new(&employment_schema);

    let request_path = directory.join("request.json");

    let education_path = directory.join("education-public.json");

    let employment_path = directory.join("employment-public.json");

    fs::write(&request_path, serde_json::to_vec(&request).unwrap()).unwrap();

    fs::write(
        &education_path,
        serde_json::to_vec(&education_public).unwrap(),
    )
    .unwrap();

    fs::write(
        &employment_path,
        serde_json::to_vec(&employment_public).unwrap(),
    )
    .unwrap();

    let probe = PathBuf::from(env!("CARGO_BIN_EXE_schema_reconstruct_probe"));

    // these are two fresh operating-system processes. each process separately
    // parses all three inputs and reconstructs the complete backend schema.
    let first = successful_stdout(run_probe(
        &probe,
        &request_path,
        &education_path,
        &employment_path,
    ));

    let second = successful_stdout(run_probe(
        &probe,
        &request_path,
        &education_path,
        &employment_path,
    ));

    assert_eq!(
        first, second,
        "identical public inputs must reconstruct identical schemas across processes"
    );

    let expected_schema_id = presentation_schema_id(&request).unwrap();

    assert!(first.contains(&format!("schema_id={expected_schema_id}\n")));

    assert!(first.contains(&format!("statement_count={CORE_STATEMENT_COUNT}\n")));

    let mut expected_ids = vec![SIG_EDUCATION, SIG_EMPLOYMENT, EQ_HOLDER_LINK_SECRET];

    for name in RangeLogicalName::ALL {
        expected_ids.push(name.commitment_statement_id());

        expected_ids.push(name.range_statement_id());
    }

    for id in expected_ids {
        assert!(
            first.contains(&format!("statement={id}\n")),
            "missing statement id {id}"
        );
    }

    fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn request_context_mutation_changes_cross_process_schema_output() {
    let directory = temp_directory();

    fs::create_dir_all(&directory).unwrap();

    let request = sample_request();

    let mut changed_request = request.clone();

    changed_request.verifier.audience =
        Audience::new("https://different-verifier.example").unwrap();

    let education_schema = education_schema();

    let employment_schema = employment_schema();

    let (education_public, _education_secret) = Issuer::<BbsScheme>::new(&education_schema);

    let (employment_public, _employment_secret) = Issuer::<BbsScheme>::new(&employment_schema);

    let request_path = directory.join("request.json");

    let changed_request_path = directory.join("changed-request.json");

    let education_path = directory.join("education-public.json");

    let employment_path = directory.join("employment-public.json");

    fs::write(&request_path, serde_json::to_vec(&request).unwrap()).unwrap();

    fs::write(
        &changed_request_path,
        serde_json::to_vec(&changed_request).unwrap(),
    )
    .unwrap();

    fs::write(
        &education_path,
        serde_json::to_vec(&education_public).unwrap(),
    )
    .unwrap();

    fs::write(
        &employment_path,
        serde_json::to_vec(&employment_public).unwrap(),
    )
    .unwrap();

    let probe = PathBuf::from(env!("CARGO_BIN_EXE_schema_reconstruct_probe"));

    let original = successful_stdout(run_probe(
        &probe,
        &request_path,
        &education_path,
        &employment_path,
    ));

    let changed = successful_stdout(run_probe(
        &probe,
        &changed_request_path,
        &education_path,
        &employment_path,
    ));

    assert_ne!(
        original, changed,
        "changing verifier context must change the request-bound compiled schema"
    );

    assert_ne!(
        presentation_schema_id(&request,).unwrap(),
        presentation_schema_id(&changed_request,).unwrap()
    );

    fs::remove_dir_all(&directory).unwrap();
}
