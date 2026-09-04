//! reusable issuer core for the university and employer services
//!
//! this crate owns service lifecycle, authenticated state persistence,
//! synthetic subject lookup, one-time issuance sessions and the canonical
//! issuer http api. anonymous credential backend types remain inside
//! `crypto-adapter`.

#![forbid(unsafe_code)]

mod errors;
mod model;
mod secret_state;
mod service;
mod sessions;
mod subjects;

pub use errors::IssuerServiceError;

pub use model::{
    BLIND_ISSUANCE_VERSION, BlindIssueRequestV1, BlindIssueResponseV1, BootstrapConfig,
    BootstrapSummary, HealthResponseV1, ISSUANCE_SESSION_LIFETIME_SECONDS,
    ISSUANCE_SESSION_VERSION, IssuanceSessionRequestV1, IssuanceSessionResponseV1,
    IssuerServiceRole, PersistedIssuerServiceConfigV1, SERVICE_CONFIG_VERSION, ServeConfig,
};

pub use secret_state::{
    EncryptedSecretEnvelopeV1, MASTER_SECRET_BYTES, MasterSecret, SECRET_ENVELOPE_VERSION,
    SecretObjectMetadata, decrypt_secret, encrypt_secret, read_encrypted_secret,
    write_encrypted_secret_atomic,
};

pub use service::{
    LoadedIssuerService, bootstrap_issuer, issuer_router, load_issuer, serve_issuer,
};

pub(crate) use errors::ApiError;

pub(crate) use sessions::SessionStore;

pub(crate) use subjects::{SubjectData, SubjectStore};
