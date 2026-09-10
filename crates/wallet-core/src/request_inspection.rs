//! Display-safe verifier request inspection model.

use did_resolver::DidDocument;

use domain_model::{IssuerDefinitionEnvelopeV1, VerifierRequestEnvelopeV1};

use serde::Serialize;

use crate::{WalletCore, WalletError, verification_context::authenticate_verification_context};

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct VerificationRequestInspection {
    pub request_id: String,

    pub verifier_did: String,

    pub audience: String,

    pub education_issuer_did: String,

    pub employment_issuer_did: String,

    pub policy_id: String,

    pub policy_version: u32,

    pub created_at: i64,

    pub expires_at: i64,

    pub verification_day: i64,

    pub minimum_isced_level: i64,

    pub maximum_isced_level: i64,

    pub minimum_annual_income_inr: i64,

    pub require_same_holder_binding: bool,

    pub require_current_validity: bool,

    pub will_reveal: Vec<String>,

    pub will_prove_privately: Vec<String>,

    pub kept_hidden: Vec<String>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn inspect(
    wallet: &WalletCore,
    request_envelope: &VerifierRequestEnvelopeV1,
    verifier_did_document: &DidDocument,
    education_did_document: &DidDocument,
    education_definition: &IssuerDefinitionEnvelopeV1,
    employment_did_document: &DidDocument,
    employment_definition: &IssuerDefinitionEnvelopeV1,
    now: i64,
) -> Result<VerificationRequestInspection, WalletError> {
    if !wallet.is_unlocked() {
        return Err(WalletError::WalletLocked);
    }

    let request = authenticate_verification_context(
        request_envelope,
        verifier_did_document,
        education_did_document,
        education_definition,
        employment_did_document,
        employment_definition,
        now,
    )?;

    Ok(VerificationRequestInspection {
        request_id: request.request_id.as_str().to_owned(),

        verifier_did: request.verifier.did.as_str().to_owned(),

        audience: request.verifier.audience.as_str().to_owned(),

        education_issuer_did: education_definition
            .definition
            .issuer_did
            .as_str()
            .to_owned(),

        employment_issuer_did: employment_definition
            .definition
            .issuer_did
            .as_str()
            .to_owned(),

        policy_id: request.policy.policy_id.as_str().to_owned(),

        policy_version: request.policy.policy_version.get(),

        created_at: request.created_at,

        expires_at: request.expires_at,

        verification_day: request.verification_day,

        minimum_isced_level: request.policy.education.minimum_isced_level,

        maximum_isced_level: request.policy.education.maximum_isced_level,

        minimum_annual_income_inr: request.policy.employment.minimum_annual_income_inr,

        require_same_holder_binding: request.policy.require_same_holder_binding,

        require_current_validity: request.policy.require_current_validity,

        will_reveal: vec![
            "University issuer identity and education credential profile".to_owned(),
            "Employer issuer identity and employment credential profile".to_owned(),
            "Whether the requested education predicate succeeds".to_owned(),
            "Whether the requested income predicate succeeds".to_owned(),
            "Whether both credentials share the same hidden holder binding".to_owned(),
            "Whether both credentials are valid on the requested day".to_owned(),
            "Verification request and session context".to_owned(),
        ],

        will_prove_privately: vec![
            format!(
                "{} <= education ISCED level <= {}",
                request.policy.education.minimum_isced_level,
                request.policy.education.maximum_isced_level,
            ),
            format!(
                "Annual income is at least INR {}",
                request.policy.employment.minimum_annual_income_inr,
            ),
            "Both issuer-signed credentials contain the same hidden holder binding".to_owned(),
            "Both credentials are valid on the verifier-selected day".to_owned(),
            "Possession of authentic credentials under the accepted issuer definitions".to_owned(),
        ],

        kept_hidden: vec![
            "Exact annual income".to_owned(),
            "Exact ISCED level".to_owned(),
            "Holder link secret".to_owned(),
            "Raw education credential".to_owned(),
            "Raw employment credential".to_owned(),
            "Graduation date".to_owned(),
            "Employment start date".to_owned(),
            "Credential validity-date values".to_owned(),
            "Revocation identifiers".to_owned(),
        ],
    })
}
