use std::{
    fs,
    path::Path,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use credential_profiles::{education, employment_income};
use crypto_adapter::{
    BbsIssuerPublic, compile_presentation_schema, compile_revocation_presentation_schema,
    decode_presentation_bounded, verify_decoded_presentation,
};
use did_resolver::{
    DidDocument, VerificationMethod, VerificationRelationship, VerificationRelationshipEntry,
};
use domain_model::{
    Audience, CredentialProfileId, Did, EducationPolicyV1, EmploymentPolicyV1,
    HolderBindingVerificationResultV1, IssuerDefinitionEnvelopeV1, IssuerVerificationResultV1,
    PolicyId, PolicyVersion, PredicateVerificationResultV1, PresentationEnvelopeB7V1,
    PresentationEnvelopeV1, ProofProfileId, RequestId, RequestNonce, RequestStatus,
    RequestVerificationResultV1, RequestVersion, RevocationStateEnvelopeV1, RevocationStatus,
    VerificationMethodId, VerificationPolicyV1, VerificationRequestB7StateV1,
    VerificationRequestB7V1, VerificationRequestStateV1, VerificationRequestV1,
    VerificationResultV1, VerifierContextV1, VerifierRequestB7EnvelopeV1,
    VerifierRequestEnvelopeV1,
};
use issuer_definition::{
    Ed25519SigningKey, authenticate_issuer_definition, authenticate_revocation_state,
};
use rand_core::{OsRng, RngCore};
use request_auth::{
    authenticate_verifier_request, authenticate_verifier_request_b7, sign_verifier_request,
    sign_verifier_request_b7,
};
use trust_policy::{TrustDecision, TrustRegistry, TrustStatus, TrustedIssuerDefinition};
use uuid::Uuid;

use crate::{
    CreateVerificationRequestV1, MAX_REVOCATION_STATE_AGE_SECONDS, PersistedVerifierConfigV1,
    RequestStore, VERIFIER_SERVICE_CONFIG_VERSION, VERIFIER_SERVICE_ID, VerifierBootstrapConfig,
    VerifierBootstrapSummary, VerifierCoreError, VerifierMasterSecret, VerifierSecretMetadata,
    VerifierServeConfig, decrypt_secret, encrypt_secret, read_encrypted, write_encrypted,
};

const SERVICE_CONFIG_FILE: &str = "service-config.json";
const DID_DOCUMENT_FILE: &str = "did.json";
const ED25519_STATE_FILE: &str = "ed25519-key.enc.json";
const EDUCATION_DID_FILE: &str = "education-did.json";
const EDUCATION_DEFINITION_FILE: &str = "education-definition.json";
const EMPLOYMENT_DID_FILE: &str = "employment-did.json";
const EMPLOYMENT_DEFINITION_FILE: &str = "employment-definition.json";
const TRUST_FILE: &str = "trust-registry.json";
const REQUEST_DATABASE_FILE: &str = "verification-requests.db";
const ED25519_SECRET_VERSION: &str = "PPDIDZKP-VERIFIER-ED25519-V1";

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Ed25519SecretV1 {
    version: String,
    secret_key: String,
}

#[derive(Clone)]
struct IssuerMaterial {
    did_document: DidDocument,
    definition: IssuerDefinitionEnvelopeV1,
    public: BbsIssuerPublic,
}

#[derive(Clone)]
pub struct VerifierCore {
    inner: Arc<VerifierCoreInner>,
}

struct VerifierCoreInner {
    config: PersistedVerifierConfigV1,
    did_document: DidDocument,
    request_signing_key: Ed25519SigningKey,
    education: IssuerMaterial,
    employment: IssuerMaterial,
    trust: TrustRegistry,
    requests: RequestStore,
}

/// Creates a verifier's state exactly once. Partial bootstrap output is
/// removed on failure so an operator cannot mistake incomplete state for a
/// usable verifier.
pub fn bootstrap_verifier(
    config: VerifierBootstrapConfig,
) -> Result<VerifierBootstrapSummary, VerifierCoreError> {
    if config.state_dir.exists() {
        return Err(VerifierCoreError::StateAlreadyExists);
    }
    if config.master_secret_file.exists() {
        return Err(VerifierCoreError::MasterSecretAlreadyExists);
    }

    let result = bootstrap_inner(&config);
    if result.is_err() {
        let _ = fs::remove_dir_all(&config.state_dir);
        let _ = fs::remove_file(&config.master_secret_file);
    }
    result
}

fn bootstrap_inner(
    config: &VerifierBootstrapConfig,
) -> Result<VerifierBootstrapSummary, VerifierCoreError> {
    fs::create_dir_all(&config.state_dir)?;
    let now = unix_seconds()?;

    let education = load_issuer_material(
        &config.education_did_file,
        &config.education_definition_file,
        now,
        education::PROFILE_ID,
        education::PROFILE_VERSION,
    )?;
    let employment = load_issuer_material(
        &config.employment_did_file,
        &config.employment_definition_file,
        now,
        employment_income::PROFILE_ID,
        employment_income::PROFILE_VERSION,
    )?;

    let verifier_did =
        Did::new(config.verifier_did.clone()).map_err(|_| VerifierCoreError::StateMalformed)?;
    let audience =
        Audience::new(config.audience.clone()).map_err(|_| VerifierCoreError::StateMalformed)?;
    let verification_method_id =
        VerificationMethodId::new(format!("{}#request-auth-key", verifier_did))
            .map_err(|_| VerifierCoreError::StateMalformed)?;

    let signing_key = Ed25519SigningKey::generate();
    let did_document = build_verifier_did(
        verifier_did.clone(),
        verification_method_id.clone(),
        &signing_key,
    );
    let persisted = PersistedVerifierConfigV1 {
        version: VERIFIER_SERVICE_CONFIG_VERSION.to_owned(),
        service_id: VERIFIER_SERVICE_ID.to_owned(),
        verifier_did: verifier_did.clone(),
        audience: audience.clone(),
        verification_method_id: verification_method_id.clone(),
    };

    let trust_entries = vec![trust_entry(&education), trust_entry(&employment)];
    TrustRegistry::new(trust_entries.clone())
        .map_err(|_| VerifierCoreError::TrustRegistryInvalid)?;

    let master = VerifierMasterSecret::generate();
    let secret = Ed25519SecretV1 {
        version: ED25519_SECRET_VERSION.to_owned(),
        secret_key: protocol::encode_base64url_no_pad(&signing_key.to_secret_bytes()),
    };
    let plaintext = serde_json::to_vec(&secret).map_err(|_| VerifierCoreError::StateMalformed)?;
    let metadata = VerifierSecretMetadata {
        service_id: VERIFIER_SERVICE_ID,
        object_type: "request-signing-key",
        key_id: verification_method_id.as_str(),
        verifier_did: verifier_did.as_str(),
        audience: audience.as_str(),
    };
    let encrypted = encrypt_secret(&master, &metadata, &plaintext)?;

    write_json_new(&config.state_dir.join(SERVICE_CONFIG_FILE), &persisted)?;
    write_json_new(&config.state_dir.join(DID_DOCUMENT_FILE), &did_document)?;
    write_json_new(
        &config.state_dir.join(EDUCATION_DID_FILE),
        &education.did_document,
    )?;
    write_json_new(
        &config.state_dir.join(EDUCATION_DEFINITION_FILE),
        &education.definition,
    )?;
    write_json_new(
        &config.state_dir.join(EMPLOYMENT_DID_FILE),
        &employment.did_document,
    )?;
    write_json_new(
        &config.state_dir.join(EMPLOYMENT_DEFINITION_FILE),
        &employment.definition,
    )?;
    write_json_new(&config.state_dir.join(TRUST_FILE), &trust_entries)?;
    write_encrypted(&config.state_dir.join(ED25519_STATE_FILE), &encrypted)?;
    RequestStore::create_new(&config.state_dir.join(REQUEST_DATABASE_FILE))?;
    master.write_new(&config.master_secret_file)?;

    Ok(VerifierBootstrapSummary {
        verifier_did: verifier_did.to_string(),
        education_definition_digest: education.definition.definition_digest.as_str().to_owned(),
        employment_definition_digest: employment.definition.definition_digest.as_str().to_owned(),
    })
}

/// Loads all persisted state and verifies it before the HTTP listener can bind.
pub fn load_verifier(config: &VerifierServeConfig) -> Result<VerifierCore, VerifierCoreError> {
    if !config.state_dir.is_dir() {
        return Err(VerifierCoreError::StateMissing);
    }

    let persisted =
        read_json::<PersistedVerifierConfigV1>(&config.state_dir.join(SERVICE_CONFIG_FILE))?;
    if persisted.version != VERIFIER_SERVICE_CONFIG_VERSION
        || persisted.service_id != VERIFIER_SERVICE_ID
    {
        return Err(VerifierCoreError::ConfigurationMismatch);
    }

    let did_document = read_json::<DidDocument>(&config.state_dir.join(DID_DOCUMENT_FILE))?;
    if did_document.id != persisted.verifier_did {
        return Err(VerifierCoreError::ConfigurationMismatch);
    }

    let master = VerifierMasterSecret::load(&config.master_secret_file)?;
    let metadata = VerifierSecretMetadata {
        service_id: VERIFIER_SERVICE_ID,
        object_type: "request-signing-key",
        key_id: persisted.verification_method_id.as_str(),
        verifier_did: persisted.verifier_did.as_str(),
        audience: persisted.audience.as_str(),
    };
    let encrypted = read_encrypted(&config.state_dir.join(ED25519_STATE_FILE))?;
    let plaintext = decrypt_secret(&master, &metadata, &encrypted)?;
    let secret = serde_json::from_slice::<Ed25519SecretV1>(&plaintext)
        .map_err(|_| VerifierCoreError::StateMalformed)?;
    if secret.version != ED25519_SECRET_VERSION {
        return Err(VerifierCoreError::StateMalformed);
    }
    let secret_key =
        protocol::decode_base64url_exact::<32>("verifier.ed25519.secret_key", &secret.secret_key)
            .map_err(|_| VerifierCoreError::StateMalformed)?;
    let signing_key = Ed25519SigningKey::from_secret_bytes(secret_key);
    let method = did_document
        .verification_method_for_relationship(
            &persisted.verification_method_id,
            VerificationRelationship::Authentication,
        )
        .map_err(|_| VerifierCoreError::ConfigurationMismatch)?;
    if signing_key.public_key().to_jwk() != method.public_key_jwk {
        return Err(VerifierCoreError::ConfigurationMismatch);
    }

    let now = unix_seconds()?;
    let education = load_issuer_material(
        &config.state_dir.join(EDUCATION_DID_FILE),
        &config.state_dir.join(EDUCATION_DEFINITION_FILE),
        now,
        education::PROFILE_ID,
        education::PROFILE_VERSION,
    )?;
    let employment = load_issuer_material(
        &config.state_dir.join(EMPLOYMENT_DID_FILE),
        &config.state_dir.join(EMPLOYMENT_DEFINITION_FILE),
        now,
        employment_income::PROFILE_ID,
        employment_income::PROFILE_VERSION,
    )?;
    let trust_entries =
        read_json::<Vec<TrustedIssuerDefinition>>(&config.state_dir.join(TRUST_FILE))?;
    let trust =
        TrustRegistry::new(trust_entries).map_err(|_| VerifierCoreError::TrustRegistryInvalid)?;
    let requests = RequestStore::open_existing(&config.state_dir.join(REQUEST_DATABASE_FILE))?;
    Ok(VerifierCore {
        inner: Arc::new(VerifierCoreInner {
            config: persisted,
            did_document,
            request_signing_key: signing_key,
            education,
            employment,
            trust,
            requests,
        }),
    })
}

impl VerifierCore {
    pub fn did_document(&self) -> DidDocument {
        self.inner.did_document.clone()
    }

    /// Creates and persists a signed request before returning it to a caller.
    pub fn create_request(
        &self,
        options: CreateVerificationRequestV1,
        now: i64,
    ) -> Result<VerifierRequestEnvelopeV1, VerifierCoreError> {
        let request = self.build_request_v1(options, now)?;
        let envelope = sign_verifier_request(
            request,
            &self.inner.request_signing_key,
            &self.inner.config.verification_method_id,
        )?;
        self.inner.requests.insert(&envelope)?;
        Ok(envelope)
    }

    /// Creates a distinct signed request whose holder consent must include B7
    /// non-revocation and the request's maximum accepted accumulator age.
    pub fn create_request_b7(
        &self,
        options: CreateVerificationRequestV1,
        now: i64,
    ) -> Result<VerifierRequestB7EnvelopeV1, VerifierCoreError> {
        let request = VerificationRequestB7V1 {
            version: RequestVersion::new(protocol::constants::REQUEST_B7_VERSION)
                .map_err(|_| VerifierCoreError::StateMalformed)?,
            proof_profile: ProofProfileId::new(protocol::constants::B7_PROOF_PROFILE)
                .map_err(|_| VerifierCoreError::StateMalformed)?,
            base_request: self.build_request_v1(options, now)?,
            non_revocation_required: true,
            maximum_state_age_seconds: protocol::constants::B7_MAX_REVOCATION_STATE_AGE_SECONDS,
        };
        let envelope = sign_verifier_request_b7(
            request,
            &self.inner.request_signing_key,
            &self.inner.config.verification_method_id,
        )?;
        self.inner.requests.insert_b7(&envelope)?;
        Ok(envelope)
    }

    fn build_request_v1(
        &self,
        options: CreateVerificationRequestV1,
        now: i64,
    ) -> Result<VerificationRequestV1, VerifierCoreError> {
        let threshold = options
            .minimum_annual_income_inr
            .unwrap_or(protocol::constants::DEFAULT_MINIMUM_ANNUAL_INCOME_INR);
        if !(employment_income::ANNUAL_INCOME_INR_MIN..=employment_income::ANNUAL_INCOME_INR_MAX)
            .contains(&threshold)
        {
            return Err(VerifierCoreError::InvalidIncomeThreshold);
        }
        if !self.issuer_is_trusted(&self.inner.education, now)
            || !self.issuer_is_trusted(&self.inner.employment, now)
        {
            return Err(VerifierCoreError::TrustedIssuerUnavailable);
        }

        let mut nonce = [0_u8; 32];
        OsRng.fill_bytes(&mut nonce);
        let request = VerificationRequestV1 {
            version: RequestVersion::new(protocol::constants::REQUEST_VERSION)
                .map_err(|_| VerifierCoreError::StateMalformed)?,
            request_id: RequestId::new(Uuid::new_v4().to_string())
                .map_err(|_| VerifierCoreError::StateMalformed)?,
            verifier: VerifierContextV1 {
                did: self.inner.config.verifier_did.clone(),
                audience: self.inner.config.audience.clone(),
            },
            created_at: now,
            expires_at: now + protocol::constants::REQUEST_DEFAULT_LIFETIME_SECONDS,
            verification_day: now.div_euclid(86_400),
            nonce: RequestNonce::new(protocol::encode_request_nonce(&nonce))
                .map_err(|_| VerifierCoreError::StateMalformed)?,
            proof_profile: ProofProfileId::new(protocol::constants::PROOF_PROFILE)
                .map_err(|_| VerifierCoreError::StateMalformed)?,
            policy: VerificationPolicyV1 {
                policy_id: PolicyId::new("employment-eligibility-v1")
                    .map_err(|_| VerifierCoreError::StateMalformed)?,
                policy_version: PolicyVersion::new(1),
                education: EducationPolicyV1 {
                    credential_profile: CredentialProfileId::new(education::PROFILE_ID)
                        .map_err(|_| VerifierCoreError::StateMalformed)?,
                    accepted_definition_digests: vec![
                        self.inner.education.definition.definition_digest.clone(),
                    ],
                    minimum_isced_level: protocol::constants::MINIMUM_ISCED_LEVEL,
                    maximum_isced_level: protocol::constants::MAXIMUM_ISCED_LEVEL,
                },
                employment: EmploymentPolicyV1 {
                    credential_profile: CredentialProfileId::new(employment_income::PROFILE_ID)
                        .map_err(|_| VerifierCoreError::StateMalformed)?,
                    accepted_definition_digests: vec![
                        self.inner.employment.definition.definition_digest.clone(),
                    ],
                    minimum_annual_income_inr: threshold,
                },
                require_same_holder_binding: true,
                require_current_validity: true,
            },
        };

        crypto_adapter::validate_request_profile_domains(&request)?;
        Ok(request)
    }

    pub fn request_state(
        &self,
        request_id: &RequestId,
        now: i64,
    ) -> Result<VerificationRequestStateV1, VerifierCoreError> {
        self.inner.requests.state(request_id, now)
    }

    pub fn request_state_b7(
        &self,
        request_id: &RequestId,
        now: i64,
    ) -> Result<VerificationRequestB7StateV1, VerifierCoreError> {
        self.inner.requests.state_b7(request_id, now)
    }

    /*
     * Demo/application result lookup.
     *
     * This does not alter the frozen proof protocol.
     * VerificationResultV1 contains only verifier-safe
     * result information and no holder secrets or raw
     * presentation bytes.
     */
    pub fn verification_result(
        &self,
        request_id: &RequestId,
    ) -> Result<VerificationResultV1, VerifierCoreError> {
        self.inner.requests.result(request_id)
    }

    pub fn verification_result_b7(
        &self,
        request_id: &RequestId,
    ) -> Result<VerificationResultV1, VerifierCoreError> {
        self.inner.requests.result_b7(request_id)
    }

    /// Verifies a B7 proof against the exact stored B7 request and issuer
    /// states supplied by the verifier's trusted state-retrieval layer.
    pub fn verify_presentation_b7(
        &self,
        envelope: &PresentationEnvelopeB7V1,
        education_state: &RevocationStateEnvelopeV1,
        employment_state: &RevocationStateEnvelopeV1,
        now: i64,
    ) -> Result<VerificationResultV1, VerifierCoreError> {
        let stored = self.inner.requests.load_b7(&envelope.request_id, now)?;
        match stored.status {
            RequestStatus::Issued => {}
            RequestStatus::Consumed => return Err(VerifierCoreError::RequestAlreadyUsed),
            RequestStatus::Expired => return Err(VerifierCoreError::RequestExpired),
        }

        let authenticated =
            authenticate_verifier_request_b7(&stored.envelope, &self.inner.did_document, now)?;
        let request = authenticated.request();
        let base_request = &request.base_request;
        if envelope.request_id != base_request.request_id
            || envelope.request_digest != authenticated.digest().to_base64url()
            || envelope.proof_profile != request.proof_profile
            || envelope.version != protocol::constants::B7_PRESENTATION_ENVELOPE_VERSION
        {
            return Err(VerifierCoreError::RequestContextMismatch);
        }

        crypto_adapter::validate_request_profile_domains(base_request)?;
        authenticate_issuer_definition(
            &self.inner.education.definition,
            &self.inner.education.did_document,
            now,
        )
        .map_err(|_| VerifierCoreError::IssuerMaterialInvalid)?;
        authenticate_issuer_definition(
            &self.inner.employment.definition,
            &self.inner.employment.did_document,
            now,
        )
        .map_err(|_| VerifierCoreError::IssuerMaterialInvalid)?;

        if !base_request
            .policy
            .education
            .accepted_definition_digests
            .contains(&self.inner.education.definition.definition_digest)
            || !base_request
                .policy
                .employment
                .accepted_definition_digests
                .contains(&self.inner.employment.definition.definition_digest)
        {
            return Err(VerifierCoreError::RequestContextMismatch);
        }

        let education_authenticated = authenticate_revocation_state(
            education_state,
            &self.inner.education.did_document,
            &self.inner.education.definition.definition_digest,
            now,
        )
        .map_err(|_| VerifierCoreError::RevocationStateInvalid)?;
        let employment_authenticated = authenticate_revocation_state(
            employment_state,
            &self.inner.employment.did_document,
            &self.inner.employment.definition.definition_digest,
            now,
        )
        .map_err(|_| VerifierCoreError::RevocationStateInvalid)?;

        ensure_revocation_state_freshness_with_limit(
            education_authenticated.state().updated_at,
            now,
            request.maximum_state_age_seconds,
        )?;
        ensure_revocation_state_freshness_with_limit(
            employment_authenticated.state().updated_at,
            now,
            request.maximum_state_age_seconds,
        )?;

        // Persist each authenticated state before proof verification. An
        // invalid proof must not enable a later replay of an older accumulator.
        self.inner.requests.accept_revocation_state_snapshot(
            education_authenticated
                .state()
                .issuer_definition_digest
                .as_str(),
            education_authenticated.state().sequence_number,
            education_authenticated.digest(),
            education_authenticated.state().updated_at,
        )?;
        self.inner.requests.accept_revocation_state_snapshot(
            employment_authenticated
                .state()
                .issuer_definition_digest
                .as_str(),
            employment_authenticated.state().sequence_number,
            employment_authenticated.digest(),
            employment_authenticated.state().updated_at,
        )?;

        crypto_adapter::verify_b7_revocation_checked_presentation(
            envelope,
            &self.inner.education.public,
            &self.inner.employment.public,
            request,
            education_state,
            employment_state,
        )?;

        let education_trusted = self.issuer_is_trusted(&self.inner.education, now);
        let employment_trusted = self.issuer_is_trusted(&self.inner.employment, now);
        let trusted = education_trusted && employment_trusted;
        let mut reason_codes = Vec::new();
        if !education_trusted {
            reason_codes.push("EDUCATION_ISSUER_NOT_TRUSTED".to_owned());
        }
        if !employment_trusted {
            reason_codes.push("EMPLOYMENT_ISSUER_NOT_TRUSTED".to_owned());
        }

        let result = VerificationResultV1 {
            version: protocol::constants::VERIFICATION_RESULT_VERSION.to_owned(),
            request: RequestVerificationResultV1 {
                authenticated: true,
                fresh: true,
                not_expired: true,
                not_previously_consumed: true,
            },
            cryptographic_proof_valid: true,
            issuers: vec![
                issuer_result("education", education_trusted),
                issuer_result("employment", employment_trusted),
            ],
            holder_binding: HolderBindingVerificationResultV1 {
                same_hidden_binding: true,
            },
            predicates: PredicateVerificationResultV1 {
                minimum_education_level: true,
                minimum_income: true,
                education_currently_valid: true,
                employment_currently_valid: true,
            },
            revocation_status: RevocationStatus::NonRevoked,
            policy_satisfied: true,
            overall: trusted,
            reason_codes,
        };

        if result.overall
            && !self.inner.requests.consume_b7_with_result(
                &base_request.request_id,
                now,
                &result,
            )?
        {
            return Err(VerifierCoreError::RequestAlreadyUsed);
        }

        Ok(result)
    }

    /// Verifies against the stored request and atomically consumes only a
    /// successful, trusted presentation.
    /// Frozen mandatory-core verification.
    ///
    /// Revocation remains explicitly NOT_CHECKED.
    pub fn verify_presentation(
        &self,
        envelope: &PresentationEnvelopeV1,
        now: i64,
    ) -> Result<VerificationResultV1, VerifierCoreError> {
        self.verify_presentation_internal(envelope, now, None)
    }

    /// Optional Milestone-9 B7 verification.
    ///
    /// Both dynamic states must authenticate under their
    /// corresponding issuer DID assertionMethod before the
    /// non-revocation statements are even compiled.
    pub fn verify_presentation_with_revocation(
        &self,
        envelope: &PresentationEnvelopeV1,
        education_state: &RevocationStateEnvelopeV1,
        employment_state: &RevocationStateEnvelopeV1,
        now: i64,
    ) -> Result<VerificationResultV1, VerifierCoreError> {
        self.verify_presentation_internal(envelope, now, Some((education_state, employment_state)))
    }

    fn verify_presentation_internal(
        &self,
        envelope: &PresentationEnvelopeV1,
        now: i64,
        revocation_states: Option<(&RevocationStateEnvelopeV1, &RevocationStateEnvelopeV1)>,
    ) -> Result<VerificationResultV1, VerifierCoreError> {
        let stored = self.inner.requests.load(&envelope.request_id, now)?;

        match stored.status {
            RequestStatus::Issued => {}

            RequestStatus::Consumed => {
                return Err(VerifierCoreError::RequestAlreadyUsed);
            }

            RequestStatus::Expired => {
                return Err(VerifierCoreError::RequestExpired);
            }
        }

        let request = &stored.envelope.request;

        if envelope.version != protocol::constants::PRESENTATION_ENVELOPE_VERSION
            || envelope.request_digest != stored.envelope.request_digest
            || envelope.proof_profile != request.proof_profile
        {
            return Err(VerifierCoreError::RequestContextMismatch);
        }

        authenticate_verifier_request(&stored.envelope, &self.inner.did_document, now)?;

        authenticate_issuer_definition(
            &self.inner.education.definition,
            &self.inner.education.did_document,
            now,
        )
        .map_err(|_| VerifierCoreError::IssuerMaterialInvalid)?;

        authenticate_issuer_definition(
            &self.inner.employment.definition,
            &self.inner.employment.did_document,
            now,
        )
        .map_err(|_| VerifierCoreError::IssuerMaterialInvalid)?;

        if !request
            .policy
            .education
            .accepted_definition_digests
            .contains(&self.inner.education.definition.definition_digest)
            || !request
                .policy
                .employment
                .accepted_definition_digests
                .contains(&self.inner.employment.definition.definition_digest)
        {
            return Err(VerifierCoreError::RequestContextMismatch);
        }

        let education_trust = self.inner.trust.evaluate(
            &self.inner.education.definition.definition,
            &self.inner.education.definition.definition_digest,
            now,
        );

        let employment_trust = self.inner.trust.evaluate(
            &self.inner.employment.definition.definition,
            &self.inner.employment.definition.definition_digest,
            now,
        );

        let (schema, revocation_status) = if let Some((education_state, employment_state)) =
            revocation_states
        {
            let education_authenticated = authenticate_revocation_state(
                education_state,
                &self.inner.education.did_document,
                &self.inner.education.definition.definition_digest,
                now,
            )
            .map_err(|_| VerifierCoreError::RevocationStateInvalid)?;

            let employment_authenticated = authenticate_revocation_state(
                employment_state,
                &self.inner.employment.did_document,
                &self.inner.employment.definition.definition_digest,
                now,
            )
            .map_err(|_| VerifierCoreError::RevocationStateInvalid)?;

            ensure_revocation_state_freshness(education_authenticated.state().updated_at, now)?;
            ensure_revocation_state_freshness(employment_authenticated.state().updated_at, now)?;

            // Advance the durable high-water mark immediately after the
            // issuer state authenticates and passes freshness checks. An
            // invalid proof must not let a later request replay an older
            // but otherwise valid signed accumulator.
            self.inner.requests.accept_revocation_state_snapshot(
                education_authenticated
                    .state()
                    .issuer_definition_digest
                    .as_str(),
                education_authenticated.state().sequence_number,
                education_authenticated.digest(),
                education_authenticated.state().updated_at,
            )?;
            self.inner.requests.accept_revocation_state_snapshot(
                employment_authenticated
                    .state()
                    .issuer_definition_digest
                    .as_str(),
                employment_authenticated.state().sequence_number,
                employment_authenticated.digest(),
                employment_authenticated.state().updated_at,
            )?;

            (
                compile_revocation_presentation_schema(
                    &self.inner.education.public,
                    &self.inner.employment.public,
                    request,
                    education_state,
                    employment_state,
                )?,
                RevocationStatus::NonRevoked,
            )
        } else {
            (
                compile_presentation_schema(
                    &self.inner.education.public,
                    &self.inner.employment.public,
                    request,
                )?,
                RevocationStatus::NotChecked,
            )
        };

        let presentation = decode_presentation_bounded(
            &envelope.version,
            envelope.proof_profile.as_str(),
            &envelope.presentation,
            &schema,
        )?;

        verify_decoded_presentation(&presentation, &schema, request)?;

        let education_trusted = education_trust.is_trusted();
        let employment_trusted = employment_trust.is_trusted();

        let trusted = education_trusted && employment_trusted;

        let mut reason_codes = Vec::new();

        if !education_trusted {
            reason_codes.push("EDUCATION_ISSUER_NOT_TRUSTED".to_owned());
        }

        if !employment_trusted {
            reason_codes.push("EMPLOYMENT_ISSUER_NOT_TRUSTED".to_owned());
        }

        // Reaching this point means the compound cryptographic relation
        // and all mandatory hidden predicates verified successfully.
        let policy_satisfied = true;

        let overall = trusted && policy_satisfied;

        let result = VerificationResultV1 {
            version: protocol::constants::VERIFICATION_RESULT_VERSION.to_owned(),

            request: RequestVerificationResultV1 {
                authenticated: true,
                fresh: true,
                not_expired: true,
                not_previously_consumed: true,
            },

            cryptographic_proof_valid: true,

            issuers: vec![
                issuer_result("education", education_trusted),
                issuer_result("employment", employment_trusted),
            ],

            holder_binding: HolderBindingVerificationResultV1 {
                same_hidden_binding: true,
            },

            predicates: PredicateVerificationResultV1 {
                minimum_education_level: true,
                minimum_income: true,
                education_currently_valid: true,
                employment_currently_valid: true,
            },

            revocation_status,

            policy_satisfied,

            overall,

            reason_codes,
        };

        if overall
            && !self
                .inner
                .requests
                .consume_with_result(&request.request_id, now, &result)?
        {
            return Err(VerifierCoreError::RequestAlreadyUsed);
        }

        Ok(result)
    }

    fn issuer_is_trusted(&self, material: &IssuerMaterial, now: i64) -> bool {
        self.inner.trust.evaluate(
            &material.definition.definition,
            &material.definition.definition_digest,
            now,
        ) == TrustDecision::Trusted
    }
}

fn issuer_result(role: &str, trusted: bool) -> IssuerVerificationResultV1 {
    IssuerVerificationResultV1 {
        role: role.to_owned(),
        did_resolved: true,
        credential_definition_authenticated: true,
        trusted_for_profile: trusted,
    }
}

fn ensure_revocation_state_freshness(updated_at: i64, now: i64) -> Result<(), VerifierCoreError> {
    ensure_revocation_state_freshness_with_limit(updated_at, now, MAX_REVOCATION_STATE_AGE_SECONDS)
}

fn ensure_revocation_state_freshness_with_limit(
    updated_at: i64,
    now: i64,
    maximum_age_seconds: i64,
) -> Result<(), VerifierCoreError> {
    let age = now
        .checked_sub(updated_at)
        .ok_or(VerifierCoreError::RevocationStateInvalid)?;

    if maximum_age_seconds < 1 || age > maximum_age_seconds {
        return Err(VerifierCoreError::RevocationStateStale);
    }

    Ok(())
}

fn load_issuer_material(
    did_file: &Path,
    definition_file: &Path,
    now: i64,
    profile_id: &'static str,
    profile_version: u32,
) -> Result<IssuerMaterial, VerifierCoreError> {
    let did_document = read_json::<DidDocument>(did_file)?;
    let definition = read_json::<IssuerDefinitionEnvelopeV1>(definition_file)?;
    authenticate_issuer_definition(&definition, &did_document, now)
        .map_err(|_| VerifierCoreError::IssuerMaterialInvalid)?;
    if definition.definition.credential_profile.as_str() != profile_id
        || definition.definition.credential_profile_version.get() != profile_version
    {
        return Err(VerifierCoreError::IssuerMaterialInvalid);
    }
    let public = BbsIssuerPublic::from_json_value(&definition.definition.issuer_public)
        .map_err(|_| VerifierCoreError::IssuerMaterialInvalid)?;
    Ok(IssuerMaterial {
        did_document,
        definition,
        public,
    })
}

fn trust_entry(material: &IssuerMaterial) -> TrustedIssuerDefinition {
    TrustedIssuerDefinition {
        issuer_did: material.definition.definition.issuer_did.clone(),
        credential_profile: material.definition.definition.credential_profile.clone(),
        credential_profile_version: material.definition.definition.credential_profile_version,
        issuer_definition_digest: material.definition.definition_digest.clone(),
        verification_method_id: material.definition.definition.verification_method.clone(),
        trust_status: TrustStatus::Active,
        trust_valid_from: material.definition.definition.valid_from,
        trust_valid_until: Some(material.definition.definition.valid_until),
    }
}

fn build_verifier_did(
    did: Did,
    method: VerificationMethodId,
    key: &Ed25519SigningKey,
) -> DidDocument {
    DidDocument {
        id: did.clone(),
        verification_method: vec![VerificationMethod {
            id: method.clone(),
            method_type: "JsonWebKey2020".to_owned(),
            controller: did,
            public_key_jwk: key.public_key().to_jwk(),
        }],
        authentication: vec![VerificationRelationshipEntry::Reference(
            method.as_str().to_owned(),
        )],
        assertion_method: vec![],
    }
}

fn unix_seconds() -> Result<i64, VerifierCoreError> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| VerifierCoreError::StateMalformed)?
        .as_secs();
    i64::try_from(seconds).map_err(|_| VerifierCoreError::StateMalformed)
}

fn write_json_new<T: serde::Serialize>(path: &Path, value: &T) -> Result<(), VerifierCoreError> {
    use std::io::Write;
    let bytes = serde_json::to_vec_pretty(value).map_err(|_| VerifierCoreError::StateMalformed)?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    Ok(())
}

fn read_json<T: for<'de> serde::Deserialize<'de>>(path: &Path) -> Result<T, VerifierCoreError> {
    let bytes = fs::read(path).map_err(|_| VerifierCoreError::StateMissing)?;
    serde_json::from_slice(&bytes).map_err(|_| VerifierCoreError::StateMalformed)
}

#[cfg(test)]
mod revocation_freshness_tests {
    use super::*;

    #[test]
    fn authenticated_revocation_state_must_be_within_the_freshness_limit() {
        let now = 100_000;

        assert!(
            ensure_revocation_state_freshness(now - MAX_REVOCATION_STATE_AGE_SECONDS, now,).is_ok()
        );
        assert!(matches!(
            ensure_revocation_state_freshness(now - MAX_REVOCATION_STATE_AGE_SECONDS - 1, now,),
            Err(VerifierCoreError::RevocationStateStale)
        ));
    }
}
