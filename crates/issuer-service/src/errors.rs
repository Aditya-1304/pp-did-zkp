use std::io;

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};

use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum IssuerServiceError {
    #[error("issuer service state already exists")]
    StateAlreadyExists,

    #[error("service master secret already exists")]
    MasterSecretAlreadyExists,

    #[error("required issuer service state is missing")]
    StateMissing,

    #[error("issuer service state is malformed")]
    StateMalformed,

    #[error("issuer service configuration does not match expected role")]
    RoleMismatch,

    #[error("issuer service public configuration does not match signed identity material")]
    PublicConfigurationMismatch,

    #[error("issuer service state authentication failed")]
    StateAuthenticationFailed,

    #[error("subject fixture is invalid")]
    SubjectFixtureInvalid,

    #[error("issuer definition validation failed")]
    IssuerDefinitionInvalid,

    #[error("issuer backend operation failed")]
    CryptoFailure,

    #[error("i/o operation failed")]
    Io,

    #[error("http server failed")]
    HttpServer,
}

impl From<io::Error> for IssuerServiceError {
    fn from(_: io::Error) -> Self {
        Self::Io
    }
}

#[derive(Debug)]
pub(crate) struct ApiError {
    status: StatusCode,

    code: &'static str,

    message: &'static str,
}

impl ApiError {
    pub(crate) fn invalid_request() -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,

            code: "INVALID_REQUEST",

            message: "the request is invalid",
        }
    }

    pub(crate) fn authentication_failed() -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,

            code: "ISSUANCE_AUTHENTICATION_FAILED",

            message: "simulated issuer authentication failed",
        }
    }

    pub(crate) fn session_invalid() -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,

            code: "ISSUANCE_SESSION_INVALID",

            message: "issuance session is invalid or expired",
        }
    }

    pub(crate) fn blind_issuance_failed() -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,

            code: "BLIND_ISSUANCE_FAILED",

            message: "blind issuance could not be completed",
        }
    }

    pub(crate) fn persistence_failed() -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,

            code: "ISSUER_STATE_PERSISTENCE_FAILED",

            message: "issuer state could not be committed",
        }
    }

    pub(crate) fn revocation_state_unavailable() -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,

            code: "REVOCATION_STATE_UNAVAILABLE",

            message: "issuer could not publish its authenticated revocation state",
        }
    }
}

#[derive(Serialize)]
struct ApiErrorBody {
    code: &'static str,

    message: &'static str,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(ApiErrorBody {
                code: self.code,

                message: self.message,
            }),
        )
            .into_response()
    }
}
