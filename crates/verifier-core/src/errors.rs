
use std::io;

use crypto_adapter::CryptoAdapterError;

use domain_model::RequestStatus;

use request_auth::RequestAuthError;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum VerifierCoreError {
    #[error(
        "verifier state already exists"
    )]
    StateAlreadyExists,

    #[error(
        "verifier master secret already exists"
    )]
    MasterSecretAlreadyExists,

    #[error(
        "required verifier state is missing"
    )]
    StateMissing,

    #[error(
        "verifier state is malformed"
    )]
    StateMalformed,

    #[error(
        "verifier public configuration is inconsistent"
    )]
    ConfigurationMismatch,

    #[error(
        "verifier secret state authentication failed"
    )]
    StateAuthenticationFailed,

    #[error(
        "issuer material is invalid"
    )]
    IssuerMaterialInvalid,

    #[error(
        "trust registry is invalid"
    )]
    TrustRegistryInvalid,

    #[error(
        "verification request was not found"
    )]
    RequestNotFound,

    #[error(
        "verification request is no longer issued: {status}"
    )]
    RequestNotIssued {
        status: RequestStatus,
    },

    #[error(
        "verification request has expired"
    )]
    RequestExpired,

    #[error(
        "verification request has already been consumed"
    )]
    RequestAlreadyUsed,

    #[error(
        "verification result is not available"
    )]
    VerificationResultNotAvailable,

    #[error(
        "submitted presentation context does not match stored request"
    )]
    RequestContextMismatch,

    #[error(
        "configured issuer is not currently trusted"
    )]
    TrustedIssuerUnavailable,

    #[error(
        "minimum annual income threshold is outside supported range"
    )]
    InvalidIncomeThreshold,

    #[error(
        "stored verification request failed integrity checks"
    )]
    RequestStoreCorrupt,

    #[error(transparent)]
    RequestAuth(
        #[from] RequestAuthError,
    ),

    #[error(transparent)]
    Protocol(
        #[from] protocol::ProtocolError,
    ),

    #[error(transparent)]
    Crypto(
        #[from] CryptoAdapterError,
    ),

    #[error(
        "verifier database operation failed"
    )]
    Database(
        #[from] rusqlite::Error,
    ),

    #[error(
        "verifier filesystem operation failed"
    )]
    Io(
        #[from] io::Error,
    ),

    #[error(
        "authenticated revocation state is invalid"
    )]
    RevocationStateInvalid,
}
