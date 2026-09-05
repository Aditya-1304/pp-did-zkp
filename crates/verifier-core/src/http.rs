use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use domain_model::{
    PresentationEnvelopeV1, RequestId, VerificationRequestStateV1, VerificationResultV1,
    VerifierRequestEnvelopeV1,
};
use serde::Serialize;
use tokio::net::TcpListener;

use crate::{
    CreateVerificationRequestV1, VerifierCore, VerifierCoreError, VerifierHealthResponseV1,
    VerifierServeConfig, load_verifier,
};

/// Canonical Milestone-5 HTTP surface. Request state is read back from the
/// server and presentation submission never carries policy or issuer material.
pub fn verifier_router(verifier: VerifierCore) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/.well-known/did.json", get(did_document))
        .route("/v1/verification-requests", post(create_request))
        .route("/v1/verification-requests/{request_id}", get(get_request))
        .route("/v1/presentations", post(submit_presentation))
        .with_state(verifier)
}

/// Loads and authenticates all verifier state before binding the listener.
pub async fn serve_verifier(config: VerifierServeConfig) -> Result<(), VerifierCoreError> {
    let listen = config.listen;
    let verifier = load_verifier(&config)?;
    let listener = TcpListener::bind(listen)
        .await
        .map_err(|_| VerifierCoreError::StateMalformed)?;
    axum::serve(listener, verifier_router(verifier))
        .await
        .map_err(|_| VerifierCoreError::StateMalformed)
}

async fn health() -> Json<VerifierHealthResponseV1> {
    Json(VerifierHealthResponseV1 {
        status: "ok",
        service: crate::VERIFIER_SERVICE_ID,
    })
}

async fn did_document(State(verifier): State<VerifierCore>) -> Json<did_resolver::DidDocument> {
    Json(verifier.did_document())
}

async fn create_request(
    State(verifier): State<VerifierCore>,
    Json(options): Json<CreateVerificationRequestV1>,
) -> Result<Json<VerifierRequestEnvelopeV1>, ApiError> {
    Ok(Json(verifier.create_request(options, unix_seconds()?)?))
}

async fn get_request(
    State(verifier): State<VerifierCore>,
    Path(request_id): Path<String>,
) -> Result<Json<VerificationRequestStateV1>, ApiError> {
    let request_id = RequestId::new(request_id)
        .map_err(|_| ApiError::bad_request("INVALID_REQUEST_ID", "request id is invalid"))?;
    Ok(Json(verifier.request_state(&request_id, unix_seconds()?)?))
}

async fn submit_presentation(
    State(verifier): State<VerifierCore>,
    Json(envelope): Json<PresentationEnvelopeV1>,
) -> Result<Json<VerificationResultV1>, ApiError> {
    Ok(Json(
        verifier.verify_presentation(&envelope, unix_seconds()?)?,
    ))
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: &'static str,
}

impl ApiError {
    fn bad_request(code: &'static str, message: &'static str) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code,
            message,
        }
    }
}

#[derive(Serialize)]
struct ApiErrorBody {
    code: &'static str,
    message: &'static str,
}

impl From<VerifierCoreError> for ApiError {
    fn from(error: VerifierCoreError) -> Self {
        use crypto_adapter::CryptoAdapterError;

        match error {
            VerifierCoreError::RequestNotFound => Self {
                status: StatusCode::NOT_FOUND,
                code: "REQUEST_NOT_FOUND",
                message: "verification request was not found",
            },
            VerifierCoreError::RequestExpired => Self {
                status: StatusCode::GONE,
                code: "REQUEST_EXPIRED",
                message: "verification request has expired",
            },
            VerifierCoreError::RequestAlreadyUsed | VerifierCoreError::RequestNotIssued { .. } => {
                Self {
                    status: StatusCode::CONFLICT,
                    code: "REQUEST_ALREADY_USED",
                    message: "verification request is no longer usable",
                }
            }
            VerifierCoreError::RequestContextMismatch => Self::bad_request(
                "REQUEST_CONTEXT_MISMATCH",
                "presentation context does not match stored request",
            ),
            VerifierCoreError::InvalidIncomeThreshold => {
                Self::bad_request("INVALID_POLICY", "minimum income threshold is unsupported")
            }
            VerifierCoreError::Crypto(CryptoAdapterError::PresentationTooLarge) => Self {
                status: StatusCode::PAYLOAD_TOO_LARGE,
                code: "PRESENTATION_TOO_LARGE",
                message: "presentation exceeds supported size",
            },
            VerifierCoreError::Crypto(CryptoAdapterError::PresentationDeserializationFailed) => {
                Self::bad_request(
                    "PRESENTATION_DESERIALIZATION_FAILED",
                    "presentation could not be decoded",
                )
            }
            VerifierCoreError::Crypto(CryptoAdapterError::PresentationStructureInvalid) => {
                Self::bad_request(
                    "PRESENTATION_STRUCTURE_INVALID",
                    "presentation structure is invalid",
                )
            }
            VerifierCoreError::Crypto(CryptoAdapterError::PresentationCryptoInvalid) => Self {
                status: StatusCode::UNPROCESSABLE_ENTITY,
                code: "PRESENTATION_CRYPTO_INVALID",
                message: "cryptographic presentation verification failed",
            },
            VerifierCoreError::RequestAuth(_) => Self::bad_request(
                "REQUEST_AUTHENTICATION_FAILED",
                "stored or submitted request authentication failed",
            ),
            VerifierCoreError::IssuerMaterialInvalid => Self::bad_request(
                "ISSUER_DEFINITION_AUTHENTICATION_FAILED",
                "issuer credential definition authentication failed",
            ),
            _ => Self {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                code: "INTERNAL_ERROR",
                message: "verifier could not complete the request",
            },
        }
    }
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

fn unix_seconds() -> Result<i64, ApiError> {
    use std::time::{SystemTime, UNIX_EPOCH};
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ApiError {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: "INTERNAL_ERROR",
            message: "system clock is unavailable",
        })?
        .as_secs();
    i64::try_from(seconds).map_err(|_| ApiError {
        status: StatusCode::INTERNAL_SERVER_ERROR,
        code: "INTERNAL_ERROR",
        message: "system clock is unavailable",
    })
}
