//! backend-independent verifier request, presentation and result envelopes

use serde::{Deserialize, Serialize};

use crate::{
    ProofProfileId, RequestId, RequestStatus, RequestVersion, VerificationMethodId,
    VerificationRequestV1,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifierRequestSignatureV1 {
    pub algorithm: String,
    pub verification_method: VerificationMethodId,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifierRequestEnvelopeV1 {
    pub request: VerificationRequestV1,
    pub request_digest: String,
    pub signature: VerifierRequestSignatureV1,
}

/// A separately versioned signed extension that requires the B7 private
/// non-revocation relation while retaining the frozen B5 policy body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationRequestB7V1 {
    pub version: RequestVersion,
    pub proof_profile: ProofProfileId,
    pub base_request: VerificationRequestV1,
    pub non_revocation_required: bool,
    pub maximum_state_age_seconds: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifierRequestB7EnvelopeV1 {
    pub request: VerificationRequestB7V1,
    pub request_digest: String,
    pub signature: VerifierRequestSignatureV1,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresentationEnvelopeV1 {
    pub version: String,
    pub request_id: RequestId,
    pub request_digest: String,
    pub proof_profile: ProofProfileId,
    pub presentation: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresentationEnvelopeB7V1 {
    pub version: String,
    pub request_id: RequestId,
    pub request_digest: String,
    pub proof_profile: ProofProfileId,
    pub presentation: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationRequestStateV1 {
    pub envelope: VerifierRequestEnvelopeV1,
    pub status: RequestStatus,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationRequestB7StateV1 {
    pub envelope: VerifierRequestB7EnvelopeV1,
    pub status: RequestStatus,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestVerificationResultV1 {
    pub authenticated: bool,
    pub fresh: bool,
    pub not_expired: bool,
    pub not_previously_consumed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuerVerificationResultV1 {
    pub role: String,
    pub did_resolved: bool,
    pub credential_definition_authenticated: bool,
    pub trusted_for_profile: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HolderBindingVerificationResultV1 {
    pub same_hidden_binding: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PredicateVerificationResultV1 {
    pub minimum_education_level: bool,
    pub minimum_income: bool,
    pub education_currently_valid: bool,
    pub employment_currently_valid: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RevocationStatus {
    NotChecked,

    NonRevoked,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationResultV1 {
    pub version: String,
    pub request: RequestVerificationResultV1,
    pub cryptographic_proof_valid: bool,
    pub issuers: Vec<IssuerVerificationResultV1>,
    pub holder_binding: HolderBindingVerificationResultV1,
    pub predicates: PredicateVerificationResultV1,
    pub revocation_status: RevocationStatus,
    pub policy_satisfied: bool,
    pub overall: bool,
    pub reason_codes: Vec<String>,
}
