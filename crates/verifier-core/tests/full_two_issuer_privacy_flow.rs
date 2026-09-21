use std::{
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use credential_profiles::{
    education::{self, EducationCredentialData},
    employment_income::{self, EmploymentIncomeCredentialData},
};
use crypto_adapter::{
    blind_issue_education, blind_issue_employment, bootstrap_education_issuer,
    bootstrap_employment_issuer, current_revocation_accumulator, finalize_blind_credential,
    prepare_education_blind_request, prepare_employment_blind_request,
};
use did_resolver::{DidDocument, VerificationMethod, VerificationRelationshipEntry};
use domain_model::{
    CredentialProfileId, CredentialProfileVersion, Did, IssuerCredentialDefinitionV1,
    IssuerDefinitionEnvelopeV1, IssuerDefinitionVersion, ProofProfileId, RevocationStateEnvelopeV1,
    RevocationStateV1, VerificationMethodId,
};
use issuer_definition::{Ed25519SigningKey, sign_issuer_definition, sign_revocation_state};
use uuid::Uuid;
use verifier_core::{
    CreateVerificationRequestV1, MAX_REVOCATION_STATE_AGE_SECONDS, VerifierBootstrapConfig,
    VerifierCoreError, VerifierServeConfig, bootstrap_verifier, load_verifier,
};
use wallet_core::{WalletCore, WalletError};

const PASSWORD: &str = "milestone-five-wallet-password";

struct TestArea {
    root: PathBuf,
}

impl TestArea {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("ppdidzkp-m5-{}", Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        Self { root }
    }

    fn path(&self, value: &str) -> PathBuf {
        self.root.join(value)
    }
}

impl Drop for TestArea {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn valid_flow_consumes_request_replay_fails_and_mutated_request_is_rejected() {
    let area = TestArea::new();
    let now = unix_seconds();
    let verification_day = now.div_euclid(86_400);

    let (education_public, mut education_issuer) = bootstrap_education_issuer().unwrap();
    let (employment_public, mut employment_issuer) = bootstrap_employment_issuer().unwrap();
    let education_initial_accumulator = current_revocation_accumulator(&education_issuer);
    let employment_initial_accumulator = current_revocation_accumulator(&employment_issuer);

    let (education_did, education_definition, education_state_key) = issuer_material(
        "did:web:university.example",
        "credential-definition-key",
        education::PROFILE_ID,
        education::PROFILE_VERSION,
        education_public.to_json_value().unwrap(),
        now,
    );
    let (employment_did, employment_definition, employment_state_key) = issuer_material(
        "did:web:employer.example",
        "credential-definition-key",
        employment_income::PROFILE_ID,
        employment_income::PROFILE_VERSION,
        employment_public.to_json_value().unwrap(),
        now,
    );

    let education_did_file = area.path("education-did.json");
    let education_definition_file = area.path("education-definition.json");
    let employment_did_file = area.path("employment-did.json");
    let employment_definition_file = area.path("employment-definition.json");
    write_json(&education_did_file, &education_did);
    write_json(&education_definition_file, &education_definition);
    write_json(&employment_did_file, &employment_did);
    write_json(&employment_definition_file, &employment_definition);

    let wallet = WalletCore::create(area.path("wallet.db"), PASSWORD).unwrap();
    let holder_secret = wallet.holder_link_secret().unwrap();

    let education_request =
        prepare_education_blind_request(&education_public, &holder_secret).unwrap();
    let (education_request, education_continuation) = education_request.into_parts();
    let education_response = blind_issue_education(
        &mut education_issuer,
        &education_request,
        "edu-m5-001",
        &EducationCredentialData {
            isced_level: 6,
            degree_name: "B.Tech".to_owned(),
            field_of_study: "Computer Engineering".to_owned(),
            graduation_day: verification_day - 400,
            valid_from_day: verification_day - 30,
            valid_until_day: verification_day + 365,
        },
    )
    .unwrap();
    let education_credential =
        finalize_blind_credential(&education_response, education_continuation).unwrap();

    let employment_request =
        prepare_employment_blind_request(&employment_public, &holder_secret).unwrap();
    let (employment_request, employment_continuation) = employment_request.into_parts();
    let employment_response = blind_issue_employment(
        &mut employment_issuer,
        &employment_request,
        "emp-m5-001",
        &EmploymentIncomeCredentialData {
            annual_income_inr: 1_200_000,
            employment_start_day: verification_day - 100,
            valid_from_day: verification_day - 30,
            valid_until_day: verification_day + 365,
        },
    )
    .unwrap();
    let employment_credential =
        finalize_blind_credential(&employment_response, employment_continuation).unwrap();

    wallet
        .store_education_credential(
            education_definition.definition.issuer_did.clone(),
            education_definition.definition_digest.clone(),
            education_credential,
        )
        .unwrap();
    wallet
        .store_employment_credential(
            employment_definition.definition.issuer_did.clone(),
            employment_definition.definition_digest.clone(),
            employment_credential,
        )
        .unwrap();

    let verifier_state = area.path("verifier-state");
    let verifier_master = area.path("verifier.master");
    bootstrap_verifier(VerifierBootstrapConfig {
        state_dir: verifier_state.clone(),
        master_secret_file: verifier_master.clone(),
        verifier_did: "did:web:verifier.example".to_owned(),
        audience: "https://verifier.example".to_owned(),
        education_did_file,
        education_definition_file,
        employment_did_file,
        employment_definition_file,
    })
    .unwrap();

    let verifier_serve_config = VerifierServeConfig {
        state_dir: verifier_state,
        master_secret_file: verifier_master,
        listen: "127.0.0.1:0".parse().unwrap(),
    };
    let verifier = load_verifier(&verifier_serve_config).unwrap();

    let request = verifier
        .create_request(
            CreateVerificationRequestV1 {
                minimum_annual_income_inr: Some(800_000),
            },
            now,
        )
        .unwrap();
    assert!(matches!(
        verifier.verification_result(&request.request.request_id),
        Err(VerifierCoreError::VerificationResultNotAvailable)
    ));

    let presentation = wallet
        .create_compound_presentation_after_consent(
            &request,
            &verifier.did_document(),
            &education_did,
            &education_definition,
            &employment_did,
            &employment_definition,
            now,
        )
        .unwrap();

    let result = verifier.verify_presentation(&presentation, now).unwrap();
    assert!(result.overall);
    assert!(result.cryptographic_proof_valid);
    assert_eq!(
        result.revocation_status,
        domain_model::RevocationStatus::NotChecked
    );

    let persisted_result = verifier
        .verification_result(&request.request.request_id)
        .unwrap();

    assert_eq!(persisted_result, result);

    assert!(matches!(
        verifier.verify_presentation(&presentation, now),
        Err(VerifierCoreError::RequestAlreadyUsed)
    ));

    // The optional B7 verifier guard must reject an authenticated but stale
    // state, persist a fresh state before proof decoding, and retain that
    // high-water mark after the verifier process reloads.
    let b7_guard_request = verifier
        .create_request(
            CreateVerificationRequestV1 {
                minimum_annual_income_inr: Some(800_000),
            },
            now,
        )
        .unwrap();
    let b7_guard_b5_presentation = wallet
        .create_compound_presentation_after_consent(
            &b7_guard_request,
            &verifier.did_document(),
            &education_did,
            &education_definition,
            &employment_did,
            &employment_definition,
            now,
        )
        .unwrap();

    let education_current_accumulator = current_revocation_accumulator(&education_issuer);
    let employment_current_accumulator = current_revocation_accumulator(&employment_issuer);
    let stale_updated_at = now - MAX_REVOCATION_STATE_AGE_SECONDS - 1;
    let stale_education_state = signed_revocation_state(
        &education_definition,
        &education_state_key,
        education_current_accumulator.clone(),
        1,
        stale_updated_at,
    );
    let stale_employment_state = signed_revocation_state(
        &employment_definition,
        &employment_state_key,
        employment_current_accumulator.clone(),
        1,
        stale_updated_at,
    );
    assert!(matches!(
        verifier.verify_presentation_with_revocation(
            &b7_guard_b5_presentation,
            &stale_education_state,
            &stale_employment_state,
            now,
        ),
        Err(VerifierCoreError::RevocationStateStale)
    ));

    let current_education_state = signed_revocation_state(
        &education_definition,
        &education_state_key,
        education_current_accumulator,
        1,
        now,
    );
    let current_employment_state = signed_revocation_state(
        &employment_definition,
        &employment_state_key,
        employment_current_accumulator,
        1,
        now,
    );
    assert!(matches!(
        verifier.verify_presentation_with_revocation(
            &b7_guard_b5_presentation,
            &current_education_state,
            &current_employment_state,
            now,
        ),
        Err(VerifierCoreError::Crypto(_))
    ));

    let verifier = load_verifier(&verifier_serve_config).unwrap();
    let old_education_state = signed_revocation_state(
        &education_definition,
        &education_state_key,
        education_initial_accumulator,
        0,
        now,
    );
    let old_employment_state = signed_revocation_state(
        &employment_definition,
        &employment_state_key,
        employment_initial_accumulator,
        0,
        now,
    );
    assert!(matches!(
        verifier.verify_presentation_with_revocation(
            &b7_guard_b5_presentation,
            &old_education_state,
            &old_employment_state,
            now,
        ),
        Err(VerifierCoreError::RevocationStateRollback)
    ));

    let request_for_mutation = verifier
        .create_request(
            CreateVerificationRequestV1 {
                minimum_annual_income_inr: Some(800_000),
            },
            now,
        )
        .unwrap();
    let mut mutated = request_for_mutation.clone();
    mutated.request.policy.employment.minimum_annual_income_inr = 900_000;

    assert!(matches!(
        wallet.create_compound_presentation_after_consent(
            &mutated,
            &verifier.did_document(),
            &education_did,
            &education_definition,
            &employment_did,
            &employment_definition,
            now,
        ),
        Err(WalletError::RequestAuthenticationFailed)
    ));
}

fn issuer_material(
    did_value: &str,
    key_fragment: &str,
    profile_id: &str,
    profile_version: u32,
    issuer_public: serde_json::Value,
    now: i64,
) -> (DidDocument, IssuerDefinitionEnvelopeV1, Ed25519SigningKey) {
    let key = Ed25519SigningKey::generate();
    let did = Did::new(did_value).unwrap();
    let method = VerificationMethodId::new(format!("{did_value}#{key_fragment}")).unwrap();
    let document = DidDocument {
        id: did.clone(),
        verification_method: vec![VerificationMethod {
            id: method.clone(),
            method_type: "JsonWebKey2020".to_owned(),
            controller: did.clone(),
            public_key_jwk: key.public_key().to_jwk(),
        }],
        authentication: vec![],
        assertion_method: vec![VerificationRelationshipEntry::Reference(
            method.as_str().to_owned(),
        )],
    };
    let definition = IssuerCredentialDefinitionV1 {
        version: IssuerDefinitionVersion::new(protocol::constants::ISSUER_DEFINITION_VERSION)
            .unwrap(),
        issuer_did: did,
        credential_profile: CredentialProfileId::new(profile_id).unwrap(),
        credential_profile_version: CredentialProfileVersion::new(profile_version),
        proof_suite: ProofProfileId::new(protocol::constants::PROOF_PROFILE).unwrap(),
        credx_revision: protocol::constants::CREDX_GIT_REVISION.to_owned(),
        issuer_public,
        valid_from: now - 3_600,
        valid_until: now + 86_400,
        verification_method: method,
    };
    (
        document,
        sign_issuer_definition(definition, &key).unwrap(),
        key,
    )
}

fn signed_revocation_state(
    definition: &IssuerDefinitionEnvelopeV1,
    signing_key: &Ed25519SigningKey,
    accumulator: String,
    sequence_number: i64,
    updated_at: i64,
) -> RevocationStateEnvelopeV1 {
    sign_revocation_state(
        RevocationStateV1 {
            version: protocol::constants::REVOCATION_STATE_VERSION.to_owned(),
            issuer_definition_digest: definition.definition_digest.clone(),
            sequence_number,
            updated_at,
            accumulator,
            signature_verification_method: definition.definition.verification_method.clone(),
        },
        signing_key,
    )
    .unwrap()
}

fn write_json<T: serde::Serialize>(path: &Path, value: &T) {
    fs::write(path, serde_json::to_vec_pretty(value).unwrap()).unwrap();
}

fn unix_seconds() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}
