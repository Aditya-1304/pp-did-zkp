use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    Json, Router,
    extract::State,
    routing::{get, post},
};

use crypto_adapter::{
    BbsIssuerPublic, BbsIssuerSecretState, blind_issue_education, blind_issue_employment,
    bootstrap_education_issuer, bootstrap_employment_issuer,
};

use did_resolver::{
    DidDocument, VerificationMethod, VerificationRelationship, VerificationRelationshipEntry,
};

use domain_model::{
    CredentialProfileId, CredentialProfileVersion, Did, IssuerCredentialDefinitionV1,
    IssuerDefinitionEnvelopeV1, IssuerDefinitionVersion, ProofProfileId, VerificationMethodId,
};

use issuer_definition::{
    Ed25519SigningKey, authenticate_issuer_definition, sign_issuer_definition,
};

use protocol::{decode_base64url_exact, encode_base64url_no_pad};

use protocol::constants::{CREDX_GIT_REVISION, ISSUER_DEFINITION_VERSION, PROOF_PROFILE};

use rand_core::{OsRng, RngCore};

use serde::{Deserialize, Serialize};

use tokio::{net::TcpListener, sync::Mutex};

use crate::{
    ApiError, BLIND_ISSUANCE_VERSION, BlindIssueRequestV1, BlindIssueResponseV1, BootstrapConfig,
    BootstrapSummary, HealthResponseV1, ISSUANCE_SESSION_VERSION, IssuanceSessionRequestV1,
    IssuanceSessionResponseV1, IssuerServiceError, IssuerServiceRole, MasterSecret,
    PersistedIssuerServiceConfigV1, SERVICE_CONFIG_VERSION, SecretObjectMetadata, ServeConfig,
    SessionStore, SubjectData, SubjectStore, decrypt_secret, encrypt_secret, read_encrypted_secret,
    write_encrypted_secret_atomic,
};

const SERVICE_CONFIG_FILE: &str = "service-config.json";

const DID_DOCUMENT_FILE: &str = "did.json";

const DEFINITION_FILE: &str = "issuer-definition.json";

const ISSUER_STATE_FILE: &str = "issuer-state.enc.json";

const ED25519_STATE_FILE: &str = "ed25519-key.enc.json";

const ED25519_SECRET_VERSION: &str = "PPDIDZKP-ED25519-KEY-V1";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ed25519SecretPlaintextV1 {
    version: String,

    secret_key: String,
}

#[derive(Clone)]
pub struct LoadedIssuerService {
    inner: Arc<LoadedIssuerInner>,
}

struct LoadedIssuerInner {
    config: PersistedIssuerServiceConfigV1,

    did_document: DidDocument,

    definition: IssuerDefinitionEnvelopeV1,

    frozen_public: BbsIssuerPublic,

    issuer: Mutex<BbsIssuerSecretState>,

    master_secret: MasterSecret,

    state_dir: PathBuf,

    subjects: SubjectStore,

    sessions: SessionStore,
}

pub fn bootstrap_issuer(config: BootstrapConfig) -> Result<BootstrapSummary, IssuerServiceError> {
    if config.state_dir.exists() {
        return Err(IssuerServiceError::StateAlreadyExists);
    }

    if config.master_secret_file.exists() {
        return Err(IssuerServiceError::MasterSecretAlreadyExists);
    }

    let result = bootstrap_issuer_inner(&config);

    if result.is_err() {
        let _ = fs::remove_dir_all(&config.state_dir);

        let _ = fs::remove_file(&config.master_secret_file);
    }

    result
}

fn bootstrap_issuer_inner(
    config: &BootstrapConfig,
) -> Result<BootstrapSummary, IssuerServiceError> {
    fs::create_dir_all(&config.state_dir)?;

    let issuer_did =
        Did::new(config.issuer_did.clone()).map_err(|_| IssuerServiceError::StateMalformed)?;

    let verification_method_id =
        VerificationMethodId::new(format!("{}#credential-definition-key", issuer_did))
            .map_err(|_| IssuerServiceError::StateMalformed)?;

    let (frozen_public, issuer_state) = match config.role {
        IssuerServiceRole::University => {
            bootstrap_education_issuer().map_err(|_| IssuerServiceError::CryptoFailure)?
        }

        IssuerServiceRole::Employer => {
            bootstrap_employment_issuer().map_err(|_| IssuerServiceError::CryptoFailure)?
        }
    };

    let identity_key = Ed25519SigningKey::generate();

    let did_document = build_did_document(
        issuer_did.clone(),
        verification_method_id.clone(),
        &identity_key,
    );

    let definition = IssuerCredentialDefinitionV1 {
        version: IssuerDefinitionVersion::new(ISSUER_DEFINITION_VERSION)
            .map_err(|_| IssuerServiceError::StateMalformed)?,

        issuer_did: issuer_did.clone(),

        credential_profile: CredentialProfileId::new(config.role.profile_id())
            .map_err(|_| IssuerServiceError::StateMalformed)?,

        credential_profile_version: CredentialProfileVersion::new(config.role.profile_version()),

        proof_suite: ProofProfileId::new(PROOF_PROFILE)
            .map_err(|_| IssuerServiceError::StateMalformed)?,

        credx_revision: CREDX_GIT_REVISION.to_owned(),

        issuer_public: frozen_public
            .to_json_value()
            .map_err(|_| IssuerServiceError::CryptoFailure)?,

        valid_from: config.definition_valid_from,

        valid_until: config.definition_valid_until,

        verification_method: verification_method_id.clone(),
    };

    let definition = sign_issuer_definition(definition, &identity_key)
        .map_err(|_| IssuerServiceError::IssuerDefinitionInvalid)?;

    let persisted_config = PersistedIssuerServiceConfigV1 {
        version: SERVICE_CONFIG_VERSION.to_owned(),

        service_id: config.role.service_id().to_owned(),

        role: config.role,

        issuer_did: issuer_did.clone(),

        credential_profile: CredentialProfileId::new(config.role.profile_id())
            .map_err(|_| IssuerServiceError::StateMalformed)?,

        credential_profile_version: CredentialProfileVersion::new(config.role.profile_version()),

        verification_method_id: verification_method_id.clone(),
    };

    let master_secret = MasterSecret::generate();

    let issuer_state_json = issuer_state
        .to_versioned_json()
        .map_err(|_| IssuerServiceError::CryptoFailure)?;

    let issuer_metadata = SecretObjectMetadata {
        role: config.role,

        service_id: persisted_config.service_id.clone(),

        object_type: "issuer-backend-state".to_owned(),

        key_id: frozen_public.issuer_id().to_owned(),
    };

    let issuer_envelope = encrypt_secret(&master_secret, &issuer_metadata, &issuer_state_json)?;

    let key_plaintext = Ed25519SecretPlaintextV1 {
        version: ED25519_SECRET_VERSION.to_owned(),

        secret_key: encode_base64url_no_pad(&identity_key.to_secret_bytes()),
    };

    let key_plaintext =
        serde_json::to_vec(&key_plaintext).map_err(|_| IssuerServiceError::StateMalformed)?;

    let key_metadata = SecretObjectMetadata {
        role: config.role,

        service_id: persisted_config.service_id.clone(),

        object_type: "ed25519-definition-signing-key".to_owned(),

        key_id: verification_method_id.as_str().to_owned(),
    };

    let key_envelope = encrypt_secret(&master_secret, &key_metadata, &key_plaintext)?;

    write_json_new(
        &config.state_dir.join(SERVICE_CONFIG_FILE),
        &persisted_config,
    )?;

    write_json_new(&config.state_dir.join(DID_DOCUMENT_FILE), &did_document)?;

    write_json_new(&config.state_dir.join(DEFINITION_FILE), &definition)?;

    write_encrypted_secret_atomic(&config.state_dir.join(ISSUER_STATE_FILE), &issuer_envelope)?;

    write_encrypted_secret_atomic(&config.state_dir.join(ED25519_STATE_FILE), &key_envelope)?;

    master_secret.write_new(&config.master_secret_file)?;

    Ok(BootstrapSummary {
        role: config.role,

        issuer_did: issuer_did.to_string(),

        credential_profile: config.role.profile_id().to_owned(),

        issuer_definition_digest: definition.definition_digest.as_str().to_owned(),

        backend_issuer_id: frozen_public.issuer_id().to_owned(),
    })
}

pub fn load_issuer(config: &ServeConfig) -> Result<LoadedIssuerService, IssuerServiceError> {
    if !config.state_dir.is_dir() {
        return Err(IssuerServiceError::StateMissing);
    }

    let persisted_config =
        read_json::<PersistedIssuerServiceConfigV1>(&config.state_dir.join(SERVICE_CONFIG_FILE))?;

    if persisted_config.version != SERVICE_CONFIG_VERSION
        || persisted_config.role != config.expected_role
    {
        return Err(IssuerServiceError::RoleMismatch);
    }

    let did_document = read_json::<DidDocument>(&config.state_dir.join(DID_DOCUMENT_FILE))?;

    let definition =
        read_json::<IssuerDefinitionEnvelopeV1>(&config.state_dir.join(DEFINITION_FILE))?;

    validate_public_configuration(&persisted_config, &did_document, &definition)?;

    let frozen_public = BbsIssuerPublic::from_json_value(&definition.definition.issuer_public)
        .map_err(|_| IssuerServiceError::CryptoFailure)?;

    let master_secret = MasterSecret::load(&config.master_secret_file)?;

    let issuer_metadata = SecretObjectMetadata {
        role: persisted_config.role,

        service_id: persisted_config.service_id.clone(),

        object_type: "issuer-backend-state".to_owned(),

        key_id: frozen_public.issuer_id().to_owned(),
    };

    let issuer_envelope = read_encrypted_secret(&config.state_dir.join(ISSUER_STATE_FILE))?;

    let issuer_plaintext = decrypt_secret(&master_secret, &issuer_metadata, &issuer_envelope)?;

    let issuer = BbsIssuerSecretState::from_versioned_json(&issuer_plaintext, &frozen_public)
        .map_err(|_| IssuerServiceError::CryptoFailure)?;

    let key_metadata = SecretObjectMetadata {
        role: persisted_config.role,

        service_id: persisted_config.service_id.clone(),

        object_type: "ed25519-definition-signing-key".to_owned(),

        key_id: persisted_config.verification_method_id.as_str().to_owned(),
    };

    let key_envelope = read_encrypted_secret(&config.state_dir.join(ED25519_STATE_FILE))?;

    let key_plaintext = decrypt_secret(&master_secret, &key_metadata, &key_envelope)?;

    let key_plaintext = serde_json::from_slice::<Ed25519SecretPlaintextV1>(&key_plaintext)
        .map_err(|_| IssuerServiceError::StateMalformed)?;

    if key_plaintext.version != ED25519_SECRET_VERSION {
        return Err(IssuerServiceError::StateMalformed);
    }

    let secret_key = decode_base64url_exact::<32>("ed25519.secret_key", &key_plaintext.secret_key)
        .map_err(|_| IssuerServiceError::StateMalformed)?;

    let identity_key = Ed25519SigningKey::from_secret_bytes(secret_key);

    let method = did_document
        .verification_method_for_relationship(
            &persisted_config.verification_method_id,
            VerificationRelationship::AssertionMethod,
        )
        .map_err(|_| IssuerServiceError::IssuerDefinitionInvalid)?;

    if identity_key.public_key().to_jwk() != method.public_key_jwk {
        return Err(IssuerServiceError::IssuerDefinitionInvalid);
    }

    authenticate_issuer_definition(&definition, &did_document, unix_seconds()?)
        .map_err(|_| IssuerServiceError::IssuerDefinitionInvalid)?;

    let subjects = SubjectStore::load(persisted_config.role, &config.subjects_file)?;

    Ok(LoadedIssuerService {
        inner: Arc::new(LoadedIssuerInner {
            config: persisted_config,

            did_document,

            definition,

            frozen_public,

            issuer: Mutex::new(issuer),

            master_secret,

            state_dir: config.state_dir.clone(),

            subjects,

            sessions: SessionStore::new(),
        }),
    })
}

pub fn issuer_router(service: LoadedIssuerService) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/.well-known/did.json", get(did_document))
        .route("/v1/credential-definition", get(credential_definition))
        .route("/v1/issuance/sessions", post(create_session))
        .route("/v1/credentials/blind-issue", post(blind_issue))
        .with_state(service)
}

pub async fn serve_issuer(config: ServeConfig) -> Result<(), IssuerServiceError> {
    // all required persistent secrets are authenticated before this point.
    let listen = config.listen;

    let service = load_issuer(&config)?;

    let router = issuer_router(service);

    let listener = TcpListener::bind(listen)
        .await
        .map_err(|_| IssuerServiceError::HttpServer)?;

    axum::serve(listener, router)
        .await
        .map_err(|_| IssuerServiceError::HttpServer)
}

async fn health(State(service): State<LoadedIssuerService>) -> Json<HealthResponseV1> {
    Json(HealthResponseV1 {
        status: "ok",

        service: service.inner.config.service_id.clone(),

        credential_profile: service.inner.config.credential_profile.as_str().to_owned(),
    })
}

async fn did_document(State(service): State<LoadedIssuerService>) -> Json<DidDocument> {
    Json(service.inner.did_document.clone())
}

async fn credential_definition(
    State(service): State<LoadedIssuerService>,
) -> Json<IssuerDefinitionEnvelopeV1> {
    Json(service.inner.definition.clone())
}

async fn create_session(
    State(service): State<LoadedIssuerService>,
    Json(request): Json<IssuanceSessionRequestV1>,
) -> Result<Json<IssuanceSessionResponseV1>, ApiError> {
    if request.version != ISSUANCE_SESSION_VERSION {
        return Err(ApiError::invalid_request());
    }

    let subject = service
        .inner
        .subjects
        .authenticate(&request.local_subject_ref, &request.demo_auth_code)
        .ok_or_else(ApiError::authentication_failed)?;

    let session = service
        .inner
        .sessions
        .create(
            subject,
            unix_seconds().map_err(|_| ApiError::invalid_request())?,
        )
        .await;

    Ok(Json(IssuanceSessionResponseV1 {
        version: ISSUANCE_SESSION_VERSION.to_owned(),

        issuance_session_id: session.id,

        expires_at: session.expires_at,
    }))
}

async fn blind_issue(
    State(service): State<LoadedIssuerService>,
    Json(request): Json<BlindIssueRequestV1>,
) -> Result<Json<BlindIssueResponseV1>, ApiError> {
    if request.version != BLIND_ISSUANCE_VERSION {
        return Err(ApiError::invalid_request());
    }

    let now = unix_seconds().map_err(|_| ApiError::invalid_request())?;

    let subject = service
        .inner
        .sessions
        .take(&request.issuance_session_id, now)
        .await
        .ok_or_else(ApiError::session_invalid)?;

    let revocation_id = random_revocation_id();

    let mut issuer = service.inner.issuer.lock().await;

    let blind_credential_bundle = match (service.inner.config.role, subject) {
        (IssuerServiceRole::University, SubjectData::Education(data)) => {
            blind_issue_education(&mut issuer, &request.blind_request, &revocation_id, &data)
        }

        (IssuerServiceRole::Employer, SubjectData::Employment(data)) => {
            blind_issue_employment(&mut issuer, &request.blind_request, &revocation_id, &data)
        }

        _ => {
            return Err(ApiError::blind_issuance_failed());
        }
    }
    .map_err(|_| ApiError::blind_issuance_failed())?;

    // signing mutates revocation state. commit the updated state before the
    // credential is allowed to leave the process.
    persist_issuer_state(&service, &issuer).map_err(|_| ApiError::persistence_failed())?;

    Ok(Json(BlindIssueResponseV1 {
        version: BLIND_ISSUANCE_VERSION.to_owned(),

        credential_profile: service.inner.config.credential_profile.as_str().to_owned(),

        issuer_definition_digest: service.inner.definition.definition_digest.clone(),

        blind_credential_bundle,
    }))
}

fn persist_issuer_state(
    service: &LoadedIssuerService,
    issuer: &BbsIssuerSecretState,
) -> Result<(), IssuerServiceError> {
    let plaintext = issuer
        .to_versioned_json()
        .map_err(|_| IssuerServiceError::CryptoFailure)?;

    let metadata = SecretObjectMetadata {
        role: service.inner.config.role,

        service_id: service.inner.config.service_id.clone(),

        object_type: "issuer-backend-state".to_owned(),

        key_id: service.inner.frozen_public.issuer_id().to_owned(),
    };

    let envelope = encrypt_secret(&service.inner.master_secret, &metadata, &plaintext)?;

    write_encrypted_secret_atomic(&service.inner.state_dir.join(ISSUER_STATE_FILE), &envelope)
}

fn build_did_document(
    issuer_did: Did,
    verification_method_id: VerificationMethodId,
    signing_key: &Ed25519SigningKey,
) -> DidDocument {
    DidDocument {
        id: issuer_did.clone(),

        verification_method: vec![VerificationMethod {
            id: verification_method_id.clone(),

            method_type: "JsonWebKey2020".to_owned(),

            controller: issuer_did,

            public_key_jwk: signing_key.public_key().to_jwk(),
        }],

        authentication: vec![],

        assertion_method: vec![VerificationRelationshipEntry::Reference(
            verification_method_id.as_str().to_owned(),
        )],
    }
}

fn random_revocation_id() -> String {
    // twelve random bytes encode to sixteen unpadded base64url characters.
    let mut bytes = [0_u8; 12];

    OsRng.fill_bytes(&mut bytes);

    encode_base64url_no_pad(&bytes)
}

fn unix_seconds() -> Result<i64, IssuerServiceError> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| IssuerServiceError::StateMalformed)?;

    i64::try_from(duration.as_secs()).map_err(|_| IssuerServiceError::StateMalformed)
}

fn validate_public_configuration(
    config: &PersistedIssuerServiceConfigV1,
    did_document: &DidDocument,
    envelope: &IssuerDefinitionEnvelopeV1,
) -> Result<(), IssuerServiceError> {
    let definition = &envelope.definition;

    if config.service_id != config.role.service_id()
        || config.issuer_did != did_document.id
        || config.issuer_did != definition.issuer_did
        || config.credential_profile.as_str() != config.role.profile_id()
        || config.credential_profile != definition.credential_profile
        || config.credential_profile_version.get() != config.role.profile_version()
        || config.credential_profile_version != definition.credential_profile_version
        || config.verification_method_id != definition.verification_method
    {
        return Err(IssuerServiceError::PublicConfigurationMismatch);
    }

    Ok(())
}

fn write_json_new<T: Serialize>(path: &Path, value: &T) -> Result<(), IssuerServiceError> {
    use std::io::Write;

    let bytes = serde_json::to_vec_pretty(value).map_err(|_| IssuerServiceError::StateMalformed)?;

    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;

    file.write_all(&bytes)?;

    file.sync_all()?;

    Ok(())
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, IssuerServiceError> {
    let bytes = fs::read(path).map_err(|_| IssuerServiceError::StateMissing)?;

    serde_json::from_slice(&bytes).map_err(|_| IssuerServiceError::StateMalformed)
}
