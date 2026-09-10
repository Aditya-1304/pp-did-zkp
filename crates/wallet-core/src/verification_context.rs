//! Shared authenticated verification context.
//!
//! Request inspection and proof creation both pass through this function.
//! This prevents the consent screen from describing one policy while the proof
//! path later authenticates or executes another.

use credential_profiles::{education, employment_income};

use did_resolver::DidDocument;

use domain_model::{IssuerDefinitionEnvelopeV1, VerificationRequestV1, VerifierRequestEnvelopeV1};

use issuer_definition::authenticate_issuer_definition;

use request_auth::authenticate_verifier_request;

use crate::WalletError;

#[allow(clippy::too_many_arguments)]
pub(crate) fn authenticate_verification_context(
    request_envelope: &VerifierRequestEnvelopeV1,
    verifier_did_document: &DidDocument,
    education_did_document: &DidDocument,
    education_definition: &IssuerDefinitionEnvelopeV1,
    employment_did_document: &DidDocument,
    employment_definition: &IssuerDefinitionEnvelopeV1,
    now: i64,
) -> Result<VerificationRequestV1, WalletError> {
    let authenticated = authenticate_verifier_request(request_envelope, verifier_did_document, now)
        .map_err(|_| WalletError::RequestAuthenticationFailed)?;

    let request = authenticated.request().clone();

    authenticate_issuer_definition(education_definition, education_did_document, now)
        .map_err(|_| WalletError::IssuerDefinitionAuthenticationFailed)?;

    authenticate_issuer_definition(employment_definition, employment_did_document, now)
        .map_err(|_| WalletError::IssuerDefinitionAuthenticationFailed)?;

    if request.policy.education.credential_profile.as_str() != education::PROFILE_ID
        || education_definition.definition.credential_profile.as_str() != education::PROFILE_ID
        || education_definition
            .definition
            .credential_profile_version
            .get()
            != education::PROFILE_VERSION
        || !request
            .policy
            .education
            .accepted_definition_digests
            .contains(&education_definition.definition_digest)
    {
        return Err(WalletError::IssuerDefinitionNotAccepted);
    }

    if request.policy.employment.credential_profile.as_str() != employment_income::PROFILE_ID
        || employment_definition.definition.credential_profile.as_str()
            != employment_income::PROFILE_ID
        || employment_definition
            .definition
            .credential_profile_version
            .get()
            != employment_income::PROFILE_VERSION
        || !request
            .policy
            .employment
            .accepted_definition_digests
            .contains(&employment_definition.definition_digest)
    {
        return Err(WalletError::IssuerDefinitionNotAccepted);
    }

    Ok(request)
}
