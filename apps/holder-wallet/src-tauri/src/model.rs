use did_resolver::DidDocument;

use domain_model::{IssuerDefinitionEnvelopeV1, VerificationResultV1, VerifierRequestEnvelopeV1};

use serde::{Deserialize, Serialize};

use wallet_core::{CredentialSummary, PendingCredentialIssuance, VerificationRequestInspection};

#[derive(Clone, Debug, Serialize)]
pub(crate) struct WalletStatusResponse {
    pub exists: bool,
    pub unlocked: bool,
    pub idle_auto_lock_seconds: u64,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum IssuanceKindInput {
    Education,
    Employment,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StartIssuanceInput {
    pub kind: IssuanceKindInput,
    pub issuer_base_url: String,
    pub local_subject_ref: String,
    pub demo_auth_code: String,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct StartIssuanceResponse {
    pub flow_id: String,
    pub issuer_did: String,
    pub credential_profile: String,
    pub issuer_definition_digest: String,
    pub session_expires_at: i64,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CompleteIssuanceInput {
    pub flow_id: String,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct CompleteIssuanceResponse {
    pub created_record_id: String,
    pub credential: CredentialSummary,
}

pub(crate) struct PendingIssuance {
    pub issuer_base_url: String,
    pub issuance_session_id: String,
    pub session_expires_at: i64,
    pub blind_request: serde_json::Value,
    pub pending: PendingCredentialIssuance,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateDemoRequestInput {
    pub verifier_base_url: String,
    pub minimum_annual_income_inr: i64,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct CreateDemoRequestResponse {
    pub request_id: String,
    pub expires_at: i64,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InspectVerificationInput {
    pub verifier_base_url: String,
    pub request_id: String,
    pub university_base_url: String,
    pub employer_base_url: String,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct InspectVerificationResponse {
    pub flow_id: String,
    pub inspection: VerificationRequestInspection,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ApproveVerificationInput {
    pub flow_id: String,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct ApproveVerificationResponse {
    pub request_id: String,
    pub proof_generation_ms: u64,
    pub result: VerificationResultV1,
}

pub(crate) struct PendingVerification {
    pub verifier_base_url: String,

    pub request: VerifierRequestEnvelopeV1,

    pub verifier_did: DidDocument,

    pub education_did: DidDocument,

    pub education_definition: IssuerDefinitionEnvelopeV1,

    pub employment_did: DidDocument,

    pub employment_definition: IssuerDefinitionEnvelopeV1,
}
