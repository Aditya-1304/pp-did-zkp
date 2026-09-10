use did_resolver::{
    DidDocument, DidResolverError, VerificationMethod, VerificationRelationshipEntry,
};

use domain_model::{
    CredentialProfileId, CredentialProfileVersion, Did, IssuerCredentialDefinitionV1,
    IssuerDefinitionVersion, ProofProfileId, VerificationMethodId,
};

use issuer_definition::{
    Ed25519SigningKey, IssuerDefinitionError, authenticate_issuer_definition,
    sign_issuer_definition,
};

use serde_json::json;

fn fixture() -> (Ed25519SigningKey, IssuerCredentialDefinitionV1, DidDocument) {
    let key = Ed25519SigningKey::from_secret_bytes([0x41; 32]);

    let did = Did::new("did:web:university.example").unwrap();

    let method =
        VerificationMethodId::new("did:web:university.example#credential-definition-key").unwrap();

    let definition = IssuerCredentialDefinitionV1 {
        version: IssuerDefinitionVersion::new(protocol::constants::ISSUER_DEFINITION_VERSION)
            .unwrap(),

        issuer_did: did.clone(),

        credential_profile: CredentialProfileId::new("EducationCredentialV1").unwrap(),

        credential_profile_version: CredentialProfileVersion::new(1),

        proof_suite: ProofProfileId::new(protocol::constants::PROOF_PROFILE).unwrap(),

        credx_revision: protocol::constants::CREDX_GIT_REVISION.to_owned(),

        issuer_public: json!({
            "fixture":
                "non-empty-signed-test-object"
        }),

        valid_from: 1_700_000_000,

        valid_until: 1_900_000_000,

        verification_method: method.clone(),
    };

    let document = DidDocument {
        id: did.clone(),

        verification_method: vec![VerificationMethod {
            id: method.clone(),

            method_type: "JsonWebKey2020".to_owned(),

            controller: did,

            public_key_jwk: key.public_key().to_jwk(),
        }],

        authentication: vec![],

        assertion_method: vec![VerificationRelationshipEntry::Reference(
            method.as_str().to_owned(),
        )],
    };

    (key, definition, document)
}

#[test]
fn malformed_empty_public_jwk_field_is_rejected() {
    let (key, definition, mut document) = fixture();

    let envelope = sign_issuer_definition(definition, &key).unwrap();

    document.verification_method[0].public_key_jwk.x.clear();

    assert!(matches!(
        authenticate_issuer_definition(&envelope, &document, 1_800_000_000,),
        Err(IssuerDefinitionError::Did(
            DidResolverError::MalformedVerificationMethod { .. }
        ))
    ));
}

#[test]
fn verification_method_controller_mismatch_is_rejected() {
    let (key, definition, mut document) = fixture();

    let envelope = sign_issuer_definition(definition, &key).unwrap();

    document.verification_method[0].controller = Did::new("did:web:attacker.example").unwrap();

    assert!(matches!(
        authenticate_issuer_definition(&envelope, &document, 1_800_000_000,),
        Err(IssuerDefinitionError::Did(
            DidResolverError::VerificationMethodControllerMismatch { .. }
        ))
    ));
}
