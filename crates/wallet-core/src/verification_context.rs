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

    crypto_adapter::validate_request_profile_domains(&request)
        .map_err(|_| WalletError::RequestProfileDomainInvalid)?;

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

#[cfg(test)]
mod tests {
    use credential_profiles::{education, employment_income};
    use crypto_adapter::{bootstrap_education_issuer, bootstrap_employment_issuer};
    use did_resolver::{
        DidDocument, VerificationMethod, VerificationRelationship, VerificationRelationshipEntry,
    };
    use domain_model::{
        Audience, CredentialProfileId, CredentialProfileVersion, Did, EducationPolicyV1,
        EmploymentPolicyV1, IssuerCredentialDefinitionV1, IssuerDefinitionEnvelopeV1,
        IssuerDefinitionVersion, PolicyId, PolicyVersion, ProofProfileId, RequestId, RequestNonce,
        RequestVersion, VerificationMethodId, VerificationPolicyV1, VerificationRequestV1,
        VerifierContextV1,
    };
    use issuer_definition::{Ed25519SigningKey, sign_issuer_definition};
    use protocol::constants::{
        CREDX_GIT_REVISION, ISSUER_DEFINITION_VERSION, PROOF_PROFILE, REQUEST_NONCE_BYTES,
        REQUEST_VERSION,
    };
    use request_auth::sign_verifier_request;

    use super::authenticate_verification_context;
    use crate::WalletError;

    struct VerificationContextFixture {
        request: domain_model::VerifierRequestEnvelopeV1,
        verifier_did: DidDocument,
        education_did: DidDocument,
        education_definition: IssuerDefinitionEnvelopeV1,
        employment_did: DidDocument,
        employment_definition: IssuerDefinitionEnvelopeV1,
        verifier_key: Ed25519SigningKey,
        verifier_method: VerificationMethodId,
    }

    #[test]
    fn out_of_domain_signed_request_is_rejected_before_consent() {
        let fixture = fixture();

        assert!(
            authenticate_fixture(&fixture, fixture.request.clone()).is_ok(),
            "the in-domain signed request should reach the consent context"
        );

        let mut request = fixture.request.request.clone();
        request.verification_day = -1;
        let invalid_envelope =
            sign_verifier_request(request, &fixture.verifier_key, &fixture.verifier_method)
                .unwrap();

        assert!(matches!(
            authenticate_fixture(&fixture, invalid_envelope),
            Err(WalletError::RequestProfileDomainInvalid)
        ));
    }

    fn authenticate_fixture(
        fixture: &VerificationContextFixture,
        request: domain_model::VerifierRequestEnvelopeV1,
    ) -> Result<VerificationRequestV1, WalletError> {
        authenticate_verification_context(
            &request,
            &fixture.verifier_did,
            &fixture.education_did,
            &fixture.education_definition,
            &fixture.employment_did,
            &fixture.employment_definition,
            150,
        )
    }

    fn fixture() -> VerificationContextFixture {
        let (education_public, _) = bootstrap_education_issuer().unwrap();
        let (employment_public, _) = bootstrap_employment_issuer().unwrap();

        let (education_did, education_definition) = signed_issuer_material(
            "did:web:university.example",
            education::PROFILE_ID,
            education::PROFILE_VERSION,
            education_public.to_json_value().unwrap(),
        );
        let (employment_did, employment_definition) = signed_issuer_material(
            "did:web:employer.example",
            employment_income::PROFILE_ID,
            employment_income::PROFILE_VERSION,
            employment_public.to_json_value().unwrap(),
        );

        let verifier_id = Did::new("did:web:verifier.example").unwrap();
        let verifier_method =
            VerificationMethodId::new(format!("{verifier_id}#authentication-key")).unwrap();
        let verifier_key = Ed25519SigningKey::generate();
        let verifier_did = did_document(
            verifier_id.clone(),
            verifier_method.clone(),
            &verifier_key,
            VerificationRelationship::Authentication,
        );

        let request = VerificationRequestV1 {
            version: RequestVersion::new(REQUEST_VERSION).unwrap(),
            request_id: RequestId::new("profile-domain-request").unwrap(),
            verifier: VerifierContextV1 {
                did: verifier_id,
                audience: Audience::new("https://verifier.example").unwrap(),
            },
            created_at: 100,
            expires_at: 200,
            verification_day: 20_675,
            nonce: RequestNonce::new(protocol::encode_request_nonce(&[0; REQUEST_NONCE_BYTES]))
                .unwrap(),
            proof_profile: ProofProfileId::new(PROOF_PROFILE).unwrap(),
            policy: VerificationPolicyV1 {
                policy_id: PolicyId::new("employment-eligibility-v1").unwrap(),
                policy_version: PolicyVersion::new(1),
                education: EducationPolicyV1 {
                    credential_profile: CredentialProfileId::new(education::PROFILE_ID).unwrap(),
                    accepted_definition_digests: vec![
                        education_definition.definition_digest.clone(),
                    ],
                    minimum_isced_level: 6,
                    maximum_isced_level: 8,
                },
                employment: EmploymentPolicyV1 {
                    credential_profile: CredentialProfileId::new(employment_income::PROFILE_ID)
                        .unwrap(),
                    accepted_definition_digests: vec![
                        employment_definition.definition_digest.clone(),
                    ],
                    minimum_annual_income_inr: 800_000,
                },
                require_same_holder_binding: true,
                require_current_validity: true,
            },
        };
        let request = sign_verifier_request(request, &verifier_key, &verifier_method).unwrap();

        VerificationContextFixture {
            request,
            verifier_did,
            education_did,
            education_definition,
            employment_did,
            employment_definition,
            verifier_key,
            verifier_method,
        }
    }

    fn signed_issuer_material(
        did: &str,
        profile: &str,
        profile_version: u32,
        issuer_public: serde_json::Value,
    ) -> (DidDocument, IssuerDefinitionEnvelopeV1) {
        let issuer_did = Did::new(did).unwrap();
        let method_id = VerificationMethodId::new(format!("{issuer_did}#assertion-key")).unwrap();
        let signing_key = Ed25519SigningKey::generate();
        let did_document = did_document(
            issuer_did.clone(),
            method_id.clone(),
            &signing_key,
            VerificationRelationship::AssertionMethod,
        );
        let definition = IssuerCredentialDefinitionV1 {
            version: IssuerDefinitionVersion::new(ISSUER_DEFINITION_VERSION).unwrap(),
            issuer_did,
            credential_profile: CredentialProfileId::new(profile).unwrap(),
            credential_profile_version: CredentialProfileVersion::new(profile_version),
            proof_suite: ProofProfileId::new(PROOF_PROFILE).unwrap(),
            credx_revision: CREDX_GIT_REVISION.to_owned(),
            issuer_public,
            valid_from: 0,
            valid_until: 1_000,
            verification_method: method_id,
        };
        let envelope = sign_issuer_definition(definition, &signing_key).unwrap();

        (did_document, envelope)
    }

    fn did_document(
        did: Did,
        method_id: VerificationMethodId,
        signing_key: &Ed25519SigningKey,
        relationship: VerificationRelationship,
    ) -> DidDocument {
        let method = VerificationMethod {
            id: method_id.clone(),
            method_type: "JsonWebKey2020".to_owned(),
            controller: did.clone(),
            public_key_jwk: signing_key.public_key().to_jwk(),
        };
        let relationship_reference =
            VerificationRelationshipEntry::Reference(method_id.as_str().to_owned());

        DidDocument {
            id: did,
            verification_method: vec![method],
            authentication: if relationship == VerificationRelationship::Authentication {
                vec![relationship_reference.clone()]
            } else {
                Vec::new()
            },
            assertion_method: if relationship == VerificationRelationship::AssertionMethod {
                vec![relationship_reference]
            } else {
                Vec::new()
            },
        }
    }
}
