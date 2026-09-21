//! verifier request creation, trust evaluation, compound-proof verification,
//! and atomic replay prevention

#![forbid(unsafe_code)]

mod core;
mod errors;
mod http;
mod model;
mod request_store;
mod secret_state;

pub use core::{VerifierCore, bootstrap_verifier, load_verifier};
pub use errors::VerifierCoreError;
pub use http::{serve_verifier, verifier_router};
pub use model::{
    CreateVerificationRequestV1, MAX_REVOCATION_STATE_AGE_SECONDS, PersistedVerifierConfigV1,
    VERIFIER_SERVICE_CONFIG_VERSION, VERIFIER_SERVICE_ID, VerifierBootstrapConfig,
    VerifierBootstrapSummary, VerifierHealthResponseV1, VerifierServeConfig,
};

pub(crate) use request_store::RequestStore;
pub(crate) use secret_state::{
    VerifierMasterSecret, VerifierSecretMetadata, decrypt_secret, encrypt_secret, read_encrypted,
    write_encrypted,
};
