use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Barrier},
    thread,
    time::{SystemTime, UNIX_EPOCH},
};

use credential_profiles::{
    education::{self, EducationCredentialData},
    employment_income::{self, EmploymentIncomeCredentialData},
};

use crypto_adapter::{
    CryptoAdapterError, blind_issue_education, blind_issue_employment, bootstrap_education_issuer,
    bootstrap_employment_issuer, finalize_blind_credential, prepare_education_blind_request,
    prepare_employment_blind_request,
};

use did_resolver::{DidDocument, VerificationMethod, VerificationRelationshipEntry};

use domain_model::{
    CredentialProfileId, CredentialProfileVersion, Did, IssuerCredentialDefinitionV1,
    IssuerDefinitionEnvelopeV1, IssuerDefinitionVersion, PresentationEnvelopeV1, ProofProfileId,
    RequestStatus, VerificationMethodId, VerifierRequestEnvelopeV1,
};

use issuer_definition::{Ed25519SigningKey, sign_issuer_definition};

use serde_json::json;

use trust_policy::{TrustStatus, TrustedIssuerDefinition};

use uuid::Uuid;

use verifier_core::{
    CreateVerificationRequestV1, VerifierBootstrapConfig, VerifierCore, VerifierCoreError,
    VerifierServeConfig, bootstrap_verifier, load_verifier,
};

use wallet_core::WalletCore;

const PASSWORD: &str = "milestone-seven-wallet-password";

struct TestArea {
    root: PathBuf,
}

impl TestArea {
    fn new(label: &str) -> Self {
        let root = std::env::temp_dir().join(format!("ppdidzkp-m7-{label}-{}", Uuid::new_v4(),));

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

struct Harness {
    now: i64,

    wallet: WalletCore,

    verifier: VerifierCore,

    verifier_config: VerifierServeConfig,

    education_did: DidDocument,

    education_definition: IssuerDefinitionEnvelopeV1,

    employment_did: DidDocument,

    employment_definition: IssuerDefinitionEnvelopeV1,

    _area: TestArea,
}

impl Harness {
    fn new() -> Self {
        let area = TestArea::new("harness");

        let now = unix_seconds();

        let verification_day = now.div_euclid(86_400);

        let (education_public, mut education_issuer) = bootstrap_education_issuer().unwrap();

        let (employment_public, mut employment_issuer) = bootstrap_employment_issuer().unwrap();

        let (education_did, education_definition) = issuer_material(
            "did:web:university.example",
            "credential-definition-key",
            education::PROFILE_ID,
            education::PROFILE_VERSION,
            education_public.to_json_value().unwrap(),
            now,
        );

        let (employment_did, employment_definition) = issuer_material(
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
            "edu-m7-valid",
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
            "emp-m7-valid",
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

        let verifier_config = VerifierServeConfig {
            state_dir: verifier_state,

            master_secret_file: verifier_master,

            listen: "127.0.0.1:0".parse().unwrap(),
        };

        let verifier = load_verifier(&verifier_config).unwrap();

        Self {
            now,
            wallet,
            verifier,
            verifier_config,
            education_did,
            education_definition,
            employment_did,
            employment_definition,
            _area: area,
        }
    }

    fn create_request(&self) -> VerifierRequestEnvelopeV1 {
        self.verifier
            .create_request(
                CreateVerificationRequestV1 {
                    minimum_annual_income_inr: Some(800_000),
                },
                self.now,
            )
            .unwrap()
    }

    fn create_presentation(&self, request: &VerifierRequestEnvelopeV1) -> PresentationEnvelopeV1 {
        let verifier_did = self.verifier.did_document();

        self.wallet
            .create_compound_presentation_after_consent(
                request,
                &verifier_did,
                &self.education_did,
                &self.education_definition,
                &self.employment_did,
                &self.employment_definition,
                self.now,
            )
            .unwrap()
    }
}

#[test]
fn untrusted_but_cryptographically_valid_issuer_returns_structured_failure_and_does_not_consume_request()
 {
    let harness = Harness::new();

    let request = harness.create_request();

    let presentation = harness.create_presentation(&request);

    set_trust_status(
        &harness.verifier_config.state_dir,
        TrustStatus::Suspended,
        TrustStatus::Active,
    );

    let verifier = load_verifier(&harness.verifier_config).unwrap();

    let result = verifier
        .verify_presentation(&presentation, harness.now)
        .unwrap();

    assert!(result.cryptographic_proof_valid);

    assert!(!result.overall);

    assert!(!result.issuers[0].trusted_for_profile);

    assert!(result.issuers[1].trusted_for_profile);

    assert_eq!(
        result.reason_codes,
        vec!["EDUCATION_ISSUER_NOT_TRUSTED".to_owned(),],
    );

    let state = verifier
        .request_state(&request.request.request_id, harness.now)
        .unwrap();

    assert_eq!(state.status, RequestStatus::Issued,);

    // Change the trust failure to the other issuer.
    // The request is still usable because trust failure
    // did not consume it.
    set_trust_status(
        &harness.verifier_config.state_dir,
        TrustStatus::Active,
        TrustStatus::Revoked,
    );

    let verifier = load_verifier(&harness.verifier_config).unwrap();

    let result = verifier
        .verify_presentation(&presentation, harness.now)
        .unwrap();

    assert!(result.cryptographic_proof_valid);

    assert!(!result.overall);

    assert_eq!(
        result.reason_codes,
        vec!["EMPLOYMENT_ISSUER_NOT_TRUSTED".to_owned(),],
    );

    let state = verifier
        .request_state(&request.request.request_id, harness.now)
        .unwrap();

    assert_eq!(state.status, RequestStatus::Issued,);

    // Restore trust. The same still-unconsumed valid
    // request may now complete successfully.
    set_trust_status(
        &harness.verifier_config.state_dir,
        TrustStatus::Active,
        TrustStatus::Active,
    );

    let verifier = load_verifier(&harness.verifier_config).unwrap();

    let result = verifier
        .verify_presentation(&presentation, harness.now)
        .unwrap();

    assert!(result.overall);

    assert!(result.reason_codes.is_empty());
}

#[test]
fn concurrent_duplicate_submissions_produce_exactly_one_acceptance() {
    let harness = Harness::new();

    let request = harness.create_request();

    let presentation = harness.create_presentation(&request);

    let verifier_a = harness.verifier.clone();

    let verifier_b = harness.verifier.clone();

    let presentation_a = presentation.clone();

    let presentation_b = presentation.clone();

    let barrier = Arc::new(Barrier::new(3));

    let barrier_a = Arc::clone(&barrier);

    let barrier_b = Arc::clone(&barrier);

    let now = harness.now;

    let first = thread::spawn(move || {
        barrier_a.wait();

        verifier_a.verify_presentation(&presentation_a, now)
    });

    let second = thread::spawn(move || {
        barrier_b.wait();

        verifier_b.verify_presentation(&presentation_b, now)
    });

    barrier.wait();

    let outcomes = [first.join().unwrap(), second.join().unwrap()];

    let mut accepted = 0;

    let mut replay_rejected = 0;

    for outcome in outcomes {
        match outcome {
            Ok(result) => {
                assert!(result.overall);

                accepted += 1;
            }

            Err(VerifierCoreError::RequestAlreadyUsed) => {
                replay_rejected += 1;
            }

            Err(error) => {
                panic!("unexpected concurrent verification error: {error}");
            }
        }
    }

    assert_eq!(
        accepted, 1,
        "exactly one submission must consume the request"
    );

    assert_eq!(
        replay_rejected, 1,
        "the competing submission must observe replay rejection"
    );

    let state = harness
        .verifier
        .request_state(&request.request.request_id, harness.now)
        .unwrap();

    assert_eq!(state.status, RequestStatus::Consumed,);
}

#[test]
fn hostile_presentations_do_not_consume_request_and_valid_followup_succeeds() {
    let harness = Harness::new();

    let request = harness.create_request();

    let valid = harness.create_presentation(&request);

    let mut candidates = Vec::new();

    let mut bit_flipped_bytes =
        protocol::decode_base64url_no_pad("presentation", &valid.presentation).unwrap();

    let position = bit_flipped_bytes.len() / 2;

    bit_flipped_bytes[position] ^= 0x80;

    let mut bit_flipped = valid.clone();

    bit_flipped.presentation = protocol::encode_base64url_no_pad(&bit_flipped_bytes);

    candidates.push(bit_flipped);

    let mut truncated = valid.clone();

    truncated.presentation.pop();

    candidates.push(truncated);

    let mut random = valid.clone();

    random.presentation = protocol::encode_base64url_no_pad(&[0xA5_u8; 4096]);

    candidates.push(random);

    let mut invalid_base64 = valid.clone();

    invalid_base64.presentation = "%%%not-base64url%%%".to_owned();

    candidates.push(invalid_base64);

    for hostile in candidates {
        let error = harness
            .verifier
            .verify_presentation(&hostile, harness.now)
            .unwrap_err();

        assert!(
            hostile_rejection(&error,),
            "unexpected hostile-input error: {error}"
        );

        let state = harness
            .verifier
            .request_state(&request.request.request_id, harness.now)
            .unwrap();

        assert_eq!(
            state.status,
            RequestStatus::Issued,
            "failed presentation must not consume request"
        );
    }

    let mut oversized = valid.clone();

    oversized.presentation = "A".repeat(protocol::constants::MAX_PRESENTATION_BASE64URL_CHARS + 1);

    assert!(matches!(
        harness
            .verifier
            .verify_presentation(&oversized, harness.now,),
        Err(VerifierCoreError::Crypto(
            CryptoAdapterError::PresentationTooLarge
        ))
    ));

    let state = harness
        .verifier
        .request_state(&request.request.request_id, harness.now)
        .unwrap();

    assert_eq!(state.status, RequestStatus::Issued,);

    // Most important assertion:
    // the verifier remains usable after all hostile
    // presentation attempts.
    let result = harness
        .verifier
        .verify_presentation(&valid, harness.now)
        .unwrap();

    assert!(result.overall);

    let state = harness
        .verifier
        .request_state(&request.request.request_id, harness.now)
        .unwrap();

    assert_eq!(state.status, RequestStatus::Consumed,);
}

#[test]
fn expired_request_rejects_valid_cryptographic_presentation() {
    let harness = Harness::new();

    let request = harness.create_request();

    let presentation = harness.create_presentation(&request);

    let after_expiry = request.request.expires_at + 1;

    assert!(matches!(
        harness
            .verifier
            .verify_presentation(&presentation, after_expiry,),
        Err(VerifierCoreError::RequestExpired)
    ));
}

#[test]
fn proof_from_one_session_cannot_be_rebound_to_another_request() {
    let harness = Harness::new();

    let request_a = harness.create_request();

    let presentation_a = harness.create_presentation(&request_a);

    let request_b = harness.create_request();

    let mut rebound = presentation_a.clone();

    rebound.request_id = request_b.request.request_id.clone();

    rebound.request_digest = request_b.request_digest.clone();

    assert!(
        harness
            .verifier
            .verify_presentation(&rebound, harness.now,)
            .is_err()
    );

    let state = harness
        .verifier
        .request_state(&request_b.request.request_id, harness.now)
        .unwrap();

    assert_eq!(state.status, RequestStatus::Issued,);

    let valid_b = harness.create_presentation(&request_b);

    assert!(
        harness
            .verifier
            .verify_presentation(&valid_b, harness.now,)
            .unwrap()
            .overall
    );
}

#[test]
fn signed_but_malformed_issuer_public_is_rejected_during_verifier_bootstrap() {
    let area = TestArea::new("bad-issuer-public");

    let now = unix_seconds();

    let (employment_public, _employment_issuer) = bootstrap_employment_issuer().unwrap();

    let (education_did, education_definition) = issuer_material(
        "did:web:university.example",
        "credential-definition-key",
        education::PROFILE_ID,
        education::PROFILE_VERSION,
        json!({
            "malformed": true
        }),
        now,
    );

    let (employment_did, employment_definition) = issuer_material(
        "did:web:employer.example",
        "credential-definition-key",
        employment_income::PROFILE_ID,
        employment_income::PROFILE_VERSION,
        employment_public.to_json_value().unwrap(),
        now,
    );

    let files = write_bootstrap_material(
        &area,
        &education_did,
        &education_definition,
        &employment_did,
        &employment_definition,
    );

    let result = bootstrap_verifier(VerifierBootstrapConfig {
        state_dir: area.path("verifier-state"),

        master_secret_file: area.path("verifier.master"),

        verifier_did: "did:web:verifier.example".to_owned(),

        audience: "https://verifier.example".to_owned(),

        education_did_file: files.0,

        education_definition_file: files.1,

        employment_did_file: files.2,

        employment_definition_file: files.3,
    });

    assert!(matches!(
        result,
        Err(VerifierCoreError::IssuerMaterialInvalid)
    ));
}

#[test]
fn unsupported_credential_profile_version_is_rejected() {
    let area = TestArea::new("unsupported-profile-version");

    let now = unix_seconds();

    let (education_public, _education_issuer) = bootstrap_education_issuer().unwrap();

    let (employment_public, _employment_issuer) = bootstrap_employment_issuer().unwrap();

    let (education_did, education_definition) = issuer_material(
        "did:web:university.example",
        "credential-definition-key",
        education::PROFILE_ID,
        // Deliberately unsupported.
        education::PROFILE_VERSION + 1,
        education_public.to_json_value().unwrap(),
        now,
    );

    let (employment_did, employment_definition) = issuer_material(
        "did:web:employer.example",
        "credential-definition-key",
        employment_income::PROFILE_ID,
        employment_income::PROFILE_VERSION,
        employment_public.to_json_value().unwrap(),
        now,
    );

    let files = write_bootstrap_material(
        &area,
        &education_did,
        &education_definition,
        &employment_did,
        &employment_definition,
    );

    let result = bootstrap_verifier(VerifierBootstrapConfig {
        state_dir: area.path("verifier-state"),

        master_secret_file: area.path("verifier.master"),

        verifier_did: "did:web:verifier.example".to_owned(),

        audience: "https://verifier.example".to_owned(),

        education_did_file: files.0,

        education_definition_file: files.1,

        employment_did_file: files.2,

        employment_definition_file: files.3,
    });

    assert!(matches!(
        result,
        Err(VerifierCoreError::IssuerMaterialInvalid)
    ));
}

fn hostile_rejection(error: &VerifierCoreError) -> bool {
    matches!(
        error,
        VerifierCoreError::Crypto(
            CryptoAdapterError::PresentationDeserializationFailed
                | CryptoAdapterError::PresentationStructureInvalid
                | CryptoAdapterError::PresentationCryptoInvalid
        )
    )
}

fn set_trust_status(
    state_dir: &Path,
    education_status: TrustStatus,
    employment_status: TrustStatus,
) {
    let path = state_dir.join("trust-registry.json");

    let bytes = fs::read(&path).unwrap();

    let mut entries = serde_json::from_slice::<Vec<TrustedIssuerDefinition>>(&bytes).unwrap();

    for entry in &mut entries {
        if entry.credential_profile.as_str() == education::PROFILE_ID {
            entry.trust_status = education_status;
        }

        if entry.credential_profile.as_str() == employment_income::PROFILE_ID {
            entry.trust_status = employment_status;
        }
    }

    fs::write(path, serde_json::to_vec_pretty(&entries).unwrap()).unwrap();
}

fn issuer_material(
    did_value: &str,
    key_fragment: &str,
    profile_id: &str,
    profile_version: u32,
    issuer_public: serde_json::Value,
    now: i64,
) -> (DidDocument, IssuerDefinitionEnvelopeV1) {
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

    (document, sign_issuer_definition(definition, &key).unwrap())
}

fn write_bootstrap_material(
    area: &TestArea,
    education_did: &DidDocument,
    education_definition: &IssuerDefinitionEnvelopeV1,
    employment_did: &DidDocument,
    employment_definition: &IssuerDefinitionEnvelopeV1,
) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let education_did_file = area.path("education-did.json");

    let education_definition_file = area.path("education-definition.json");

    let employment_did_file = area.path("employment-did.json");

    let employment_definition_file = area.path("employment-definition.json");

    write_json(&education_did_file, education_did);

    write_json(&education_definition_file, education_definition);

    write_json(&employment_did_file, employment_did);

    write_json(&employment_definition_file, employment_definition);

    (
        education_did_file,
        education_definition_file,
        employment_did_file,
        employment_definition_file,
    )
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
