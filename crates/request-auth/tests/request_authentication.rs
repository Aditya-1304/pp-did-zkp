use did_resolver::{
    DidDocument, DidResolverError, PublicKeyJwk, VerificationMethod, VerificationRelationshipEntry,
};

use domain_model::{
    Audience, CredentialProfileId, Did, EducationPolicyV1, EmploymentPolicyV1,
    IssuerDefinitionDigest, PolicyId, PolicyVersion, ProofProfileId, RequestId, RequestNonce,
    RequestVersion, VerificationMethodId, VerificationPolicyV1, VerificationRequestB7V1,
    VerificationRequestV1, VerifierContextV1, VerifierRequestEnvelopeV1,
};

use issuer_definition::Ed25519SigningKey;

use protocol::{
    constants::{PROOF_PROFILE, REQUEST_VERSION},
    encode_issuer_definition_digest,
};

use request_auth::{
    RequestAuthError, authenticate_verifier_request, authenticate_verifier_request_b7,
    sign_verifier_request, sign_verifier_request_b7,
};

const VERIFICATION_TIME: i64 = 1_800_000_100;

fn request() -> VerificationRequestV1 {
    VerificationRequestV1 {
        version: RequestVersion::new(REQUEST_VERSION).unwrap(),

        request_id: RequestId::new("mutation-test").unwrap(),

        verifier: VerifierContextV1 {
            did: Did::new("did:web:verifier.example").unwrap(),

            audience: Audience::new("https://verifier.example").unwrap(),
        },

        created_at: 1_800_000_000,

        expires_at: 1_800_000_300,

        verification_day: 20_833,

        nonce: RequestNonce::new(protocol::encode_request_nonce(&[0x44; 32])).unwrap(),

        proof_profile: ProofProfileId::new(PROOF_PROFILE).unwrap(),

        policy: VerificationPolicyV1 {
            policy_id: PolicyId::new("employment-eligibility-v1").unwrap(),

            policy_version: PolicyVersion::new(1),

            education: EducationPolicyV1 {
                credential_profile: CredentialProfileId::new("EducationCredentialV1").unwrap(),

                accepted_definition_digests: vec![
                    IssuerDefinitionDigest::new(encode_issuer_definition_digest(&[0x11; 32]))
                        .unwrap(),
                ],

                minimum_isced_level: 6,

                maximum_isced_level: 8,
            },

            employment: EmploymentPolicyV1 {
                credential_profile: CredentialProfileId::new("EmploymentIncomeCredentialV1")
                    .unwrap(),

                accepted_definition_digests: vec![
                    IssuerDefinitionDigest::new(encode_issuer_definition_digest(&[0x22; 32]))
                        .unwrap(),
                ],

                minimum_annual_income_inr: 800_000,
            },

            require_same_holder_binding: true,

            require_current_validity: true,
        },
    }
}

fn verifier_identity(key: &Ed25519SigningKey) -> (VerificationMethodId, DidDocument) {
    let did = Did::new("did:web:verifier.example").unwrap();

    let method = VerificationMethodId::new("did:web:verifier.example#request-auth-key").unwrap();

    let jwk: PublicKeyJwk = key.public_key().to_jwk();

    (
        method.clone(),
        DidDocument {
            id: did.clone(),

            verification_method: vec![VerificationMethod {
                id: method.clone(),

                method_type: "JsonWebKey2020".to_owned(),

                controller: did,

                public_key_jwk: jwk,
            }],

            authentication: vec![VerificationRelationshipEntry::Reference(
                method.as_str().to_owned(),
            )],

            assertion_method: vec![],
        },
    )
}

fn assert_mutation_rejected<F>(
    original: &VerifierRequestEnvelopeV1,
    did_document: &DidDocument,
    mutate: F,
) where
    F: FnOnce(&mut VerificationRequestV1),
{
    let mut changed = original.clone();

    mutate(&mut changed.request);

    assert!(
        authenticate_verifier_request(&changed, did_document, VERIFICATION_TIME,).is_err(),
        "mutated signed request was accepted"
    );
}

#[test]
fn baseline_signed_request_is_accepted() {
    let key = Ed25519SigningKey::from_secret_bytes([0x31; 32]);

    let (method, did) = verifier_identity(&key);

    let envelope = sign_verifier_request(request(), &key, &method).unwrap();

    authenticate_verifier_request(&envelope, &did, VERIFICATION_TIME).unwrap();
}

#[test]
fn b7_signature_binds_the_required_non_revocation_freshness_policy() {
    let key = Ed25519SigningKey::from_secret_bytes([0x31; 32]);
    let (method, did) = verifier_identity(&key);
    let request = VerificationRequestB7V1 {
        version: RequestVersion::new("PPDIDZKP-REQUEST-B7-V1").unwrap(),
        proof_profile: ProofProfileId::new("credx-bbs-b7-v1").unwrap(),
        base_request: request(),
        non_revocation_required: true,
        maximum_state_age_seconds: 3_600,
    };

    let envelope = sign_verifier_request_b7(request, &key, &method).unwrap();
    authenticate_verifier_request_b7(&envelope, &did, VERIFICATION_TIME).unwrap();

    let mut weakened_freshness_policy = envelope;
    weakened_freshness_policy.request.maximum_state_age_seconds = 86_400;

    assert!(matches!(
        authenticate_verifier_request_b7(&weakened_freshness_policy, &did, VERIFICATION_TIME,),
        Err(RequestAuthError::RequestDigestMismatch)
    ));
}

#[test]
fn every_security_relevant_request_field_is_digest_bound() {
    let key = Ed25519SigningKey::from_secret_bytes([0x31; 32]);

    let (method, did) = verifier_identity(&key);

    let envelope = sign_verifier_request(request(), &key, &method).unwrap();

    assert_mutation_rejected(&envelope, &did, |request| {
        request.version = RequestVersion::new("PPDIDZKP-REQUEST-V2").unwrap();
    });

    assert_mutation_rejected(&envelope, &did, |request| {
        request.request_id = RequestId::new("different-request-id").unwrap();
    });

    assert_mutation_rejected(&envelope, &did, |request| {
        request.verifier.did = Did::new("did:web:other-verifier.example").unwrap();
    });

    assert_mutation_rejected(&envelope, &did, |request| {
        request.verifier.audience = Audience::new("https://attacker.example").unwrap();
    });

    assert_mutation_rejected(&envelope, &did, |request| {
        request.created_at -= 1;
    });

    assert_mutation_rejected(&envelope, &did, |request| {
        request.expires_at += 1;
    });

    assert_mutation_rejected(&envelope, &did, |request| {
        request.verification_day += 1;
    });

    assert_mutation_rejected(&envelope, &did, |request| {
        request.nonce = RequestNonce::new(protocol::encode_request_nonce(&[0x45; 32])).unwrap();
    });

    assert_mutation_rejected(&envelope, &did, |request| {
        request.proof_profile = ProofProfileId::new("credx-bbs-v2").unwrap();
    });

    assert_mutation_rejected(&envelope, &did, |request| {
        request.policy.policy_id = PolicyId::new("another-policy-v1").unwrap();
    });

    assert_mutation_rejected(&envelope, &did, |request| {
        request.policy.policy_version = PolicyVersion::new(2);
    });

    assert_mutation_rejected(&envelope, &did, |request| {
        request.policy.education.credential_profile =
            CredentialProfileId::new("OtherEducationCredentialV1").unwrap();
    });

    assert_mutation_rejected(&envelope, &did, |request| {
        request.policy.education.accepted_definition_digests[0] =
            IssuerDefinitionDigest::new(encode_issuer_definition_digest(&[0x33; 32])).unwrap();
    });

    assert_mutation_rejected(&envelope, &did, |request| {
        request.policy.education.minimum_isced_level = 7;
    });

    assert_mutation_rejected(&envelope, &did, |request| {
        request.policy.education.maximum_isced_level = 7;
    });

    assert_mutation_rejected(&envelope, &did, |request| {
        request.policy.employment.credential_profile =
            CredentialProfileId::new("OtherEmploymentCredentialV1").unwrap();
    });

    assert_mutation_rejected(&envelope, &did, |request| {
        request.policy.employment.accepted_definition_digests[0] =
            IssuerDefinitionDigest::new(encode_issuer_definition_digest(&[0x44; 32])).unwrap();
    });

    assert_mutation_rejected(&envelope, &did, |request| {
        request.policy.employment.minimum_annual_income_inr = 900_000;
    });

    assert_mutation_rejected(&envelope, &did, |request| {
        request.policy.require_same_holder_binding = false;
    });

    assert_mutation_rejected(&envelope, &did, |request| {
        request.policy.require_current_validity = false;
    });
}

#[test]
fn changed_signature_is_rejected() {
    let key = Ed25519SigningKey::from_secret_bytes([0x31; 32]);

    let (method, did) = verifier_identity(&key);

    let mut envelope = sign_verifier_request(request(), &key, &method).unwrap();

    let mut signature = envelope.signature.value.as_bytes().to_vec();

    let last = signature.last_mut().unwrap();

    *last = if *last == b'A' { b'B' } else { b'A' };

    envelope.signature.value = String::from_utf8(signature).unwrap();

    assert!(authenticate_verifier_request(&envelope, &did, VERIFICATION_TIME,).is_err());
}

#[test]
fn assertion_only_key_cannot_authenticate_verifier_request() {
    let key = Ed25519SigningKey::from_secret_bytes([0x31; 32]);

    let (method, mut did) = verifier_identity(&key);

    let envelope = sign_verifier_request(request(), &key, &method).unwrap();

    did.authentication.clear();

    did.assertion_method = vec![VerificationRelationshipEntry::Reference(
        method.as_str().to_owned(),
    )];

    let error = authenticate_verifier_request(&envelope, &did, VERIFICATION_TIME).unwrap_err();

    assert!(matches!(
        error,
        RequestAuthError::Did(
            DidResolverError::WrongVerificationRelationship {
                relationship,
                ..
            }
        ) if relationship == "authentication"
    ));
}
