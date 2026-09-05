//! Authenticated request handling and local proof generation.
//!
//! This module keeps request authentication, issuer-definition authentication,
//! credential selection, and proof creation in the Rust wallet boundary. No
//! credential material or holder secret is exposed to a future UI layer.

use credential_profiles::{education, employment_income};

use crypto_adapter::{BbsIssuerPublic, create_compound_presentation};

use did_resolver::DidDocument;

use domain_model::{IssuerDefinitionEnvelopeV1, PresentationEnvelopeV1, VerifierRequestEnvelopeV1};

use issuer_definition::authenticate_issuer_definition;
use protocol::constants::PRESENTATION_ENVELOPE_VERSION;
use request_auth::authenticate_verifier_request;

use crate::{StoredCredential, WalletCore, WalletError};

#[allow(clippy::too_many_arguments)]
pub(crate) fn create_after_consent(
    wallet: &WalletCore,
    request_envelope: &VerifierRequestEnvelopeV1,
    verifier_did_document: &DidDocument,
    education_did_document: &DidDocument,
    education_definition: &IssuerDefinitionEnvelopeV1,
    employment_did_document: &DidDocument,
    employment_definition: &IssuerDefinitionEnvelopeV1,
    now: i64,
) -> Result<PresentationEnvelopeV1, WalletError> {
    let authenticated = authenticate_verifier_request(request_envelope, verifier_did_document, now)
        .map_err(|_| WalletError::RequestAuthenticationFailed)?;

    let request = authenticated.request();

    authenticate_issuer_definition(education_definition, education_did_document, now)
        .map_err(|_| WalletError::IssuerDefinitionAuthenticationFailed)?;
    authenticate_issuer_definition(employment_definition, employment_did_document, now)
        .map_err(|_| WalletError::IssuerDefinitionAuthenticationFailed)?;

    if education_definition.definition.credential_profile.as_str() != education::PROFILE_ID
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

    if employment_definition.definition.credential_profile.as_str() != employment_income::PROFILE_ID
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

    let credentials = wallet.load_credentials()?;

    let education_credential = select_credential(
        credentials.iter(),
        education::PROFILE_ID,
        &education_definition.definition_digest,
        education_definition.definition.issuer_did.as_str(),
    )?;
    let employment_credential = select_credential(
        credentials.iter(),
        employment_income::PROFILE_ID,
        &employment_definition.definition_digest,
        employment_definition.definition.issuer_did.as_str(),
    )?;

    let education_public =
        BbsIssuerPublic::from_json_value(&education_definition.definition.issuer_public)
            .map_err(|_| WalletError::PresentationCreationFailed)?;
    let employment_public =
        BbsIssuerPublic::from_json_value(&employment_definition.definition.issuer_public)
            .map_err(|_| WalletError::PresentationCreationFailed)?;

    let presentation = create_compound_presentation(
        &education_credential.credential,
        &employment_credential.credential,
        &education_public,
        &employment_public,
        request,
    )
    .map_err(|_| WalletError::PresentationCreationFailed)?;

    Ok(PresentationEnvelopeV1 {
        version: PRESENTATION_ENVELOPE_VERSION.to_owned(),
        request_id: request.request_id.clone(),
        request_digest: request_envelope.request_digest.clone(),
        proof_profile: request.proof_profile.clone(),
        presentation,
    })
}

fn select_credential<'a>(
    credentials: impl Iterator<Item = &'a StoredCredential>,
    profile: &'static str,
    digest: &domain_model::IssuerDefinitionDigest,
    issuer_did: &str,
) -> Result<&'a StoredCredential, WalletError> {
    let matches = credentials
        .filter(|credential| {
            credential.credential_profile.as_str() == profile
                && credential.issuer_definition_digest == *digest
                && credential.issuer_did.as_str() == issuer_did
        })
        .collect::<Vec<_>>();

    match matches.as_slice() {
        [credential] => Ok(*credential),
        [] => Err(WalletError::MissingCredentialForRequest { profile }),
        _ => Err(WalletError::AmbiguousCredentialForRequest { profile }),
    }
}
