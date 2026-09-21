use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    Json, Router,
    extract::State,
    routing::{get, post},
};

use crypto_adapter::{
    BbsIssuerPublic, BbsIssuerSecretState, blind_issue_education, blind_issue_employment,
    bootstrap_education_issuer, bootstrap_employment_issuer, current_revocation_accumulator,
};

use did_resolver::{
    DidDocument, VerificationMethod, VerificationRelationship, VerificationRelationshipEntry,
};

use domain_model::{
    CredentialProfileId, CredentialProfileVersion, Did, IssuerCredentialDefinitionV1,
    IssuerDefinitionEnvelopeV1, IssuerDefinitionVersion, ProofProfileId, RevocationStateEnvelopeV1,
    RevocationStateV1, VerificationMethodId,
};

use issuer_definition::{
    Ed25519SigningKey, authenticate_issuer_definition, sign_issuer_definition,
    sign_revocation_state,
};

use protocol::{decode_base64url_exact, encode_base64url_no_pad};

use protocol::constants::{
    CREDX_GIT_REVISION, ISSUER_DEFINITION_VERSION, PROOF_PROFILE, REVOCATION_STATE_VERSION,
};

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

const ISSUER_RUNTIME_STATE_VERSION: &str = "PPDIDZKP-ISSUER-RUNTIME-STATE-V1";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ed25519SecretPlaintextV1 {
    version: String,

    secret_key: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// Atomic encrypted snapshot joining issuer secrets with public-state ordering metadata.
struct PersistedIssuerRuntimeStateV1 {
    version: String,

    issuer_state: serde_json::Value,

    revocation_sequence_number: i64,

    revocation_updated_at: i64,
}

/// Mutable issuer state guarded as one unit while issuing and publishing state.
struct IssuerRuntimeState {
    issuer: BbsIssuerSecretState,

    revocation_sequence_number: i64,

    revocation_updated_at: i64,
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

    issuer: Mutex<IssuerRuntimeState>,

    identity_signing_key: Ed25519SigningKey,

    master_secret: MasterSecret,

    state_dir: PathBuf,

    subjects: SubjectStore,

    sessions: SessionStore,

    // Prevent issuance from state that may be ahead of its last durable commit.
    persistence_failed: AtomicBool,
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

    let issuer_state = IssuerRuntimeState {
        issuer: issuer_state,
        revocation_sequence_number: 0,
        revocation_updated_at: unix_seconds()?,
    };
    let issuer_state_json = serialize_issuer_runtime_state(&issuer_state)?;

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

    let (issuer, needs_migration) =
        deserialize_issuer_runtime_state(&issuer_plaintext, &frozen_public)?;

    if needs_migration {
        let plaintext = serialize_issuer_runtime_state(&issuer)?;
        let envelope = encrypt_secret(&master_secret, &issuer_metadata, &plaintext)?;
        write_encrypted_secret_atomic(&config.state_dir.join(ISSUER_STATE_FILE), &envelope)?;
    }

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

            identity_signing_key: identity_key,

            master_secret,

            state_dir: config.state_dir.clone(),

            subjects,

            sessions: SessionStore::new(),

            persistence_failed: AtomicBool::new(false),
        }),
    })
}

pub fn issuer_router(service: LoadedIssuerService) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/.well-known/did.json", get(did_document))
        .route("/v1/credential-definition", get(credential_definition))
        .route("/v1/revocation-state", get(revocation_state))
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

async fn health(
    State(service): State<LoadedIssuerService>,
) -> Result<Json<HealthResponseV1>, ApiError> {
    if service.inner.persistence_failed.load(Ordering::Acquire) {
        return Err(ApiError::persistence_failed());
    }

    Ok(Json(HealthResponseV1 {
        status: "ok",

        service: service.inner.config.service_id.clone(),

        credential_profile: service.inner.config.credential_profile.as_str().to_owned(),
    }))
}

async fn did_document(State(service): State<LoadedIssuerService>) -> Json<DidDocument> {
    Json(service.inner.did_document.clone())
}

async fn credential_definition(
    State(service): State<LoadedIssuerService>,
) -> Json<IssuerDefinitionEnvelopeV1> {
    Json(service.inner.definition.clone())
}

/// Publishes the current accumulator with issuer-controlled sequence and time metadata.
async fn revocation_state(
    State(service): State<LoadedIssuerService>,
) -> Result<Json<RevocationStateEnvelopeV1>, ApiError> {
    if service.inner.persistence_failed.load(Ordering::Acquire) {
        return Err(ApiError::persistence_failed());
    }

    let issuer = service.inner.issuer.lock().await;
    let state = RevocationStateV1 {
        version: REVOCATION_STATE_VERSION.to_owned(),
        issuer_definition_digest: service.inner.definition.definition_digest.clone(),
        sequence_number: issuer.revocation_sequence_number,
        updated_at: issuer.revocation_updated_at,
        accumulator: current_revocation_accumulator(&issuer.issuer),
        signature_verification_method: service.inner.config.verification_method_id.clone(),
    };

    let envelope = sign_revocation_state(state, &service.inner.identity_signing_key)
        .map_err(|_| ApiError::revocation_state_unavailable())?;

    Ok(Json(envelope))
}

async fn create_session(
    State(service): State<LoadedIssuerService>,
    Json(request): Json<IssuanceSessionRequestV1>,
) -> Result<Json<IssuanceSessionResponseV1>, ApiError> {
    if request.version != ISSUANCE_SESSION_VERSION {
        return Err(ApiError::invalid_request());
    }

    if service.inner.persistence_failed.load(Ordering::Acquire) {
        return Err(ApiError::persistence_failed());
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

    if service.inner.persistence_failed.load(Ordering::Acquire) {
        return Err(ApiError::persistence_failed());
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

    // Recheck under the issuer lock to close the race with an in-flight
    // issuance whose revocation-state commit may have failed.
    if service.inner.persistence_failed.load(Ordering::Acquire) {
        return Err(ApiError::persistence_failed());
    }

    let next_sequence_number = issuer
        .revocation_sequence_number
        .checked_add(1)
        .ok_or_else(ApiError::persistence_failed)?;

    let blind_credential_bundle = match (service.inner.config.role, subject) {
        (IssuerServiceRole::University, SubjectData::Education(data)) => blind_issue_education(
            &mut issuer.issuer,
            &request.blind_request,
            &revocation_id,
            &data,
        ),

        (IssuerServiceRole::Employer, SubjectData::Employment(data)) => blind_issue_employment(
            &mut issuer.issuer,
            &request.blind_request,
            &revocation_id,
            &data,
        ),

        _ => {
            return Err(ApiError::blind_issuance_failed());
        }
    }
    .map_err(|_| ApiError::blind_issuance_failed())?;

    issuer.revocation_sequence_number = next_sequence_number;
    issuer.revocation_updated_at = now.max(issuer.revocation_updated_at);

    // signing mutates revocation state. commit the updated state before the
    // credential is allowed to leave the process.
    if persist_issuer_state(&service, &issuer).is_err() {
        service
            .inner
            .persistence_failed
            .store(true, Ordering::Release);
        return Err(ApiError::persistence_failed());
    }

    Ok(Json(BlindIssueResponseV1 {
        version: BLIND_ISSUANCE_VERSION.to_owned(),

        credential_profile: service.inner.config.credential_profile.as_str().to_owned(),

        issuer_definition_digest: service.inner.definition.definition_digest.clone(),

        blind_credential_bundle,
    }))
}

fn persist_issuer_state(
    service: &LoadedIssuerService,
    issuer: &IssuerRuntimeState,
) -> Result<(), IssuerServiceError> {
    let plaintext = serialize_issuer_runtime_state(issuer)?;

    let metadata = SecretObjectMetadata {
        role: service.inner.config.role,

        service_id: service.inner.config.service_id.clone(),

        object_type: "issuer-backend-state".to_owned(),

        key_id: service.inner.frozen_public.issuer_id().to_owned(),
    };

    let envelope = encrypt_secret(&service.inner.master_secret, &metadata, &plaintext)?;

    write_encrypted_secret_atomic(&service.inner.state_dir.join(ISSUER_STATE_FILE), &envelope)
}

fn serialize_issuer_runtime_state(
    state: &IssuerRuntimeState,
) -> Result<Vec<u8>, IssuerServiceError> {
    let issuer_state_json = state
        .issuer
        .to_versioned_json()
        .map_err(|_| IssuerServiceError::CryptoFailure)?;
    let issuer_state = serde_json::from_slice(&issuer_state_json)
        .map_err(|_| IssuerServiceError::StateMalformed)?;
    let persisted = PersistedIssuerRuntimeStateV1 {
        version: ISSUER_RUNTIME_STATE_VERSION.to_owned(),
        issuer_state,
        revocation_sequence_number: state.revocation_sequence_number,
        revocation_updated_at: state.revocation_updated_at,
    };

    serde_json::to_vec(&persisted).map_err(|_| IssuerServiceError::StateMalformed)
}

fn deserialize_issuer_runtime_state(
    plaintext: &[u8],
    frozen_public: &BbsIssuerPublic,
) -> Result<(IssuerRuntimeState, bool), IssuerServiceError> {
    let value: serde_json::Value =
        serde_json::from_slice(plaintext).map_err(|_| IssuerServiceError::StateMalformed)?;

    if value.get("version").and_then(serde_json::Value::as_str)
        == Some(ISSUER_RUNTIME_STATE_VERSION)
    {
        let persisted: PersistedIssuerRuntimeStateV1 =
            serde_json::from_value(value).map_err(|_| IssuerServiceError::StateMalformed)?;
        if persisted.revocation_sequence_number < 0 || persisted.revocation_updated_at < 0 {
            return Err(IssuerServiceError::StateMalformed);
        }

        let issuer_state = serde_json::to_vec(&persisted.issuer_state)
            .map_err(|_| IssuerServiceError::StateMalformed)?;
        let issuer = BbsIssuerSecretState::from_versioned_json(&issuer_state, frozen_public)
            .map_err(|_| IssuerServiceError::CryptoFailure)?;

        return Ok((
            IssuerRuntimeState {
                issuer,
                revocation_sequence_number: persisted.revocation_sequence_number,
                revocation_updated_at: persisted.revocation_updated_at,
            },
            false,
        ));
    }

    // Earlier service versions persisted only backend state. Sequence 0
    // establishes the first published state; migration persists its timestamp
    // immediately so it remains stable across later restarts.
    let issuer = BbsIssuerSecretState::from_versioned_json(plaintext, frozen_public)
        .map_err(|_| IssuerServiceError::CryptoFailure)?;

    Ok((
        IssuerRuntimeState {
            issuer,
            revocation_sequence_number: 0,
            revocation_updated_at: unix_seconds()?,
        },
        true,
    ))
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

#[cfg(test)]
mod tests {
    use axum::{
        Json,
        body::{Body, to_bytes},
        extract::State,
        http::{Request, StatusCode},
        response::IntoResponse,
    };
    use crypto_adapter::{HolderLinkSecret, prepare_education_blind_request};
    use domain_model::RevocationStateEnvelopeV1;
    use issuer_definition::{authenticate_revocation_state, ensure_revocation_state_not_rollback};
    use tower::ServiceExt;

    use super::*;

    struct TestArea(PathBuf);

    impl TestArea {
        fn new() -> Self {
            let unique = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("system clock should be after the Unix epoch")
                .as_nanos();
            let root = std::env::temp_dir().join(format!(
                "ppdidzkp-issuer-persistence-{}-{unique}",
                std::process::id(),
            ));
            fs::create_dir_all(&root).expect("test directory should be created");
            Self(root)
        }

        fn path(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TestArea {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    async fn create_test_session(service: &LoadedIssuerService) -> String {
        create_session(
            State(service.clone()),
            Json(IssuanceSessionRequestV1 {
                version: ISSUANCE_SESSION_VERSION.to_owned(),
                local_subject_ref: "subject-1".to_owned(),
                demo_auth_code: "demo-code".to_owned(),
            }),
        )
        .await
        .expect("valid fixture credentials should create a session")
        .0
        .issuance_session_id
    }

    fn bootstrap_test_issuer(area: &TestArea) -> (ServeConfig, LoadedIssuerService) {
        let now = unix_seconds().expect("system clock should be valid");
        let state_dir = area.path("published-issuer-state");
        let master_secret_file = area.path("published-issuer-master.key");
        let subjects_file = area.path("published-subjects.json");
        fs::write(
            &subjects_file,
            serde_json::to_vec(&serde_json::json!([
                {
                    "local_subject_ref": "subject-1",
                    "demo_auth_code": "demo-code",
                    "degree_name": "Bachelor of Technology",
                    "field_of_study": "Computer Science",
                    "isced_level": 6,
                    "graduation_day": 19_000,
                    "valid_from_day": 18_000,
                    "valid_until_day": 30_000
                }
            ]))
            .expect("fixture should serialize"),
        )
        .expect("subjects fixture should be written");

        bootstrap_issuer(BootstrapConfig {
            role: IssuerServiceRole::University,
            issuer_did: "did:web:university.example".to_owned(),
            state_dir: state_dir.clone(),
            master_secret_file: master_secret_file.clone(),
            definition_valid_from: now - 60,
            definition_valid_until: now + 31_536_000,
        })
        .expect("issuer state should bootstrap");

        let config = ServeConfig {
            expected_role: IssuerServiceRole::University,
            state_dir,
            master_secret_file,
            subjects_file,
            listen: "127.0.0.1:0".parse().expect("test address should parse"),
        };
        let service = load_issuer(&config).expect("bootstrapped state should load");

        (config, service)
    }

    async fn published_revocation_state(
        service: &LoadedIssuerService,
    ) -> RevocationStateEnvelopeV1 {
        let response = issuer_router(service.clone())
            .oneshot(
                Request::builder()
                    .uri("/v1/revocation-state")
                    .body(Body::empty())
                    .expect("request should be valid"),
            )
            .await
            .expect("issuer router should return a response");

        assert_eq!(response.status(), StatusCode::OK);

        let body = to_bytes(response.into_body(), 16_384)
            .await
            .expect("revocation-state response should be readable");

        serde_json::from_slice(&body).expect("revocation-state response should be valid JSON")
    }

    fn test_blind_request(service: &LoadedIssuerService) -> serde_json::Value {
        prepare_education_blind_request(&service.inner.frozen_public, &HolderLinkSecret::generate())
            .expect("the configured education issuer should accept a blind request")
            .request()
            .clone()
    }

    #[tokio::test]
    async fn published_revocation_state_is_signed_and_survives_issuer_restart() {
        let area = TestArea::new();
        let (config, service) = bootstrap_test_issuer(&area);

        let initial_envelope = published_revocation_state(&service).await;
        let initial = authenticate_revocation_state(
            &initial_envelope,
            &service.inner.did_document,
            &service.inner.definition.definition_digest,
            unix_seconds().expect("system clock should be valid"),
        )
        .expect("published state should authenticate under the issuer DID");
        assert_eq!(initial.state().sequence_number, 0);

        let issuance_session_id = create_test_session(&service).await;
        let Json(issuance_response) = blind_issue(
            State(service.clone()),
            Json(BlindIssueRequestV1 {
                version: BLIND_ISSUANCE_VERSION.to_owned(),
                issuance_session_id,
                blind_request: test_blind_request(&service),
            }),
        )
        .await
        .expect("valid issuance should commit issuer and revocation state");
        assert_eq!(issuance_response.version, BLIND_ISSUANCE_VERSION);

        let current_envelope = published_revocation_state(&service).await;
        let current = authenticate_revocation_state(
            &current_envelope,
            &service.inner.did_document,
            &service.inner.definition.definition_digest,
            unix_seconds().expect("system clock should be valid"),
        )
        .expect("updated state should authenticate under the issuer DID");
        assert_eq!(current.state().sequence_number, 1);
        ensure_revocation_state_not_rollback(&initial, &current)
            .expect("newly published state should advance from the initial state");
        assert_ne!(initial.digest(), current.digest());

        drop(service);
        let restarted = load_issuer(&config).expect("durable issuer state should reload");
        let restarted_envelope = published_revocation_state(&restarted).await;
        let restarted_state = authenticate_revocation_state(
            &restarted_envelope,
            &restarted.inner.did_document,
            &restarted.inner.definition.definition_digest,
            unix_seconds().expect("system clock should be valid"),
        )
        .expect("restarted issuer should publish authenticated current state");

        assert_eq!(restarted_state.state().sequence_number, 1);
        assert_eq!(restarted_state.digest(), current.digest());
        ensure_revocation_state_not_rollback(&current, &restarted_state)
            .expect("restart must preserve the last published state");
    }

    #[tokio::test]
    async fn legacy_issuer_state_is_migrated_before_publication() {
        let area = TestArea::new();
        let (config, service) = bootstrap_test_issuer(&area);
        let legacy_plaintext = {
            let issuer = service.inner.issuer.lock().await;
            issuer
                .issuer
                .to_versioned_json()
                .expect("backend state should serialize in its previous format")
        };
        let metadata = SecretObjectMetadata {
            role: service.inner.config.role,
            service_id: service.inner.config.service_id.clone(),
            object_type: "issuer-backend-state".to_owned(),
            key_id: service.inner.frozen_public.issuer_id().to_owned(),
        };
        let envelope = encrypt_secret(&service.inner.master_secret, &metadata, &legacy_plaintext)
            .expect("legacy backend state should be encrypted for the fixture");
        write_encrypted_secret_atomic(&service.inner.state_dir.join(ISSUER_STATE_FILE), &envelope)
            .expect("legacy backend state should replace the fixture state atomically");
        drop(service);

        let first_restart = load_issuer(&config).expect("legacy service state should migrate");
        let first_state = published_revocation_state(&first_restart).await;
        drop(first_restart);

        // A legacy state has no saved timestamp. Waiting across a wall-clock
        // second proves migration persists one stable timestamp on first load.
        tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;

        let second_restart = load_issuer(&config).expect("migrated service state should reload");
        let second_state = published_revocation_state(&second_restart).await;

        assert_eq!(first_state.state.sequence_number, 0);
        assert_eq!(second_state.state.sequence_number, 0);
        assert_eq!(first_state.state_digest, second_state.state_digest);
    }

    #[tokio::test]
    async fn persistence_failure_prevents_later_issuance_in_the_same_process() {
        let area = TestArea::new();
        let now = unix_seconds().expect("system clock should be valid");
        let state_dir = area.path("issuer-state");
        let master_secret_file = area.path("issuer-master.key");
        let subjects_file = area.path("subjects.json");
        fs::write(
            &subjects_file,
            serde_json::to_vec(&serde_json::json!([
                {
                    "local_subject_ref": "subject-1",
                    "demo_auth_code": "demo-code",
                    "degree_name": "Bachelor of Technology",
                    "field_of_study": "Computer Science",
                    "isced_level": 6,
                    "graduation_day": 19_000,
                    "valid_from_day": 18_000,
                    "valid_until_day": 30_000
                }
            ]))
            .expect("fixture should serialize"),
        )
        .expect("subjects fixture should be written");

        bootstrap_issuer(BootstrapConfig {
            role: IssuerServiceRole::University,
            issuer_did: "did:web:university.example".to_owned(),
            state_dir: state_dir.clone(),
            master_secret_file: master_secret_file.clone(),
            definition_valid_from: now - 60,
            definition_valid_until: now + 31_536_000,
        })
        .expect("issuer state should bootstrap");

        let service = load_issuer(&ServeConfig {
            expected_role: IssuerServiceRole::University,
            state_dir: state_dir.clone(),
            master_secret_file,
            subjects_file,
            listen: "127.0.0.1:0".parse().expect("test address should parse"),
        })
        .expect("bootstrapped state should load");

        let first_session_id = create_test_session(&service).await;
        let second_session_id = create_test_session(&service).await;
        let state_file = state_dir.join(ISSUER_STATE_FILE);
        let backup_file = area.path("issuer-state.backup");
        fs::rename(&state_file, &backup_file).expect("state should be backed up");
        fs::create_dir(&state_file).expect("directory should block the atomic file replacement");

        let first_response = blind_issue(
            State(service.clone()),
            Json(BlindIssueRequestV1 {
                version: BLIND_ISSUANCE_VERSION.to_owned(),
                issuance_session_id: first_session_id,
                blind_request: test_blind_request(&service),
            }),
        )
        .await;
        let first_error =
            first_response.expect_err("a failed state commit must not release a credential");
        assert_eq!(
            first_error.into_response().status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );

        fs::remove_dir(&state_file).expect("state-file obstruction should be removed");
        fs::rename(&backup_file, &state_file).expect("durable state should be restored");

        let second_response = blind_issue(
            State(service.clone()),
            Json(BlindIssueRequestV1 {
                version: BLIND_ISSUANCE_VERSION.to_owned(),
                issuance_session_id: second_session_id,
                blind_request: test_blind_request(&service),
            }),
        )
        .await;
        let second_error =
            second_response.expect_err("the service must stay fail-closed after a commit failure");

        assert_eq!(
            second_error.into_response().status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );

        let session_error = create_session(
            State(service.clone()),
            Json(IssuanceSessionRequestV1 {
                version: ISSUANCE_SESSION_VERSION.to_owned(),
                local_subject_ref: "subject-1".to_owned(),
                demo_auth_code: "demo-code".to_owned(),
            }),
        )
        .await
        .expect_err("the poisoned issuer must reject new sessions");
        assert_eq!(
            session_error.into_response().status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );

        let health_error = health(State(service))
            .await
            .expect_err("a poisoned issuer must report itself unavailable");
        assert_eq!(
            health_error.into_response().status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
}
