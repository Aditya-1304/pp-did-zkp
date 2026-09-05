use did_resolver::{DidDocument, PublicKeyJwk, VerificationMethod, VerificationRelationshipEntry};

use domain_model::{
    Audience, CredentialProfileId, Did, EducationPolicyV1, EmploymentPolicyV1,
    IssuerDefinitionDigest, PolicyId, PolicyVersion, ProofProfileId, RequestId, RequestNonce,
    RequestVersion, VerificationMethodId, VerificationPolicyV1, VerificationRequestV1,
    VerifierContextV1,
};

use issuer_definition::Ed25519SigningKey;

use protocol::{
    constants::{PROOF_PROFILE, REQUEST_VERSION},
    encode_issuer_definition_digest,
};

use request_auth::{authenticate_verifier_request, sign_verifier_request};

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

#[test]
fn any_request_mutation_invalidates_existing_digest_and_signature() {
    let key = Ed25519SigningKey::from_secret_bytes([0x31; 32]);
    let (method, did) = verifier_identity(&key);
    let envelope = sign_verifier_request(request(), &key, &method).unwrap();

    authenticate_verifier_request(&envelope, &did, 1_800_000_100).unwrap();

    let mut changed = envelope.clone();
    changed.request.policy.employment.minimum_annual_income_inr = 900_000;

    assert!(authenticate_verifier_request(&changed, &did, 1_800_000_100).is_err());
}
