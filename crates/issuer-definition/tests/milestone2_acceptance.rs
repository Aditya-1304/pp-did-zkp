//! milestone-2 acceptance matrix
//!
//! realistic bugs covered here:
//! - trusting the wrong did document
//! - accepting a signature made by another key
//! - ignoring did verification relationships
//! - accepting a digest that no longer represents the signed definition

use did_resolver::{DidDocument, PublicKeyJwk, VerificationMethod, VerificationRelationshipEntry};

use domain_model::{
    CredentialProfileId, CredentialProfileVersion, Did, IssuerCredentialDefinitionV1,
    IssuerDefinitionDigest, IssuerDefinitionVersion, ProofProfileId, VerificationMethodId,
};

use issuer_definition::{
    Ed25519SigningKey, IssuerDefinitionError, authenticate_issuer_definition,
    sign_issuer_definition,
};

use protocol::constants::{CREDX_GIT_REVISION, ISSUER_DEFINITION_VERSION, PROOF_PROFILE};

use protocol::encode_issuer_definition_digest;

use serde_json::json;

const VERIFICATION_TIME: i64 = 1_800_000_000;

fn signing_key(byte: u8) -> Ed25519SigningKey {
    Ed25519SigningKey::from_secret_bytes([byte; 32])
}

fn definition() -> IssuerCredentialDefinitionV1 {
    IssuerCredentialDefinitionV1 {
        version: IssuerDefinitionVersion::new(ISSUER_DEFINITION_VERSION).unwrap(),

        issuer_did: Did::new("did:web:university.example").unwrap(),

        credential_profile: CredentialProfileId::new("EducationCredentialV1").unwrap(),

        credential_profile_version: CredentialProfileVersion::new(1),

        proof_suite: ProofProfileId::new(PROOF_PROFILE).unwrap(),

        credx_revision: CREDX_GIT_REVISION.to_owned(),

        issuer_public: json!({
            "id": "frozen-education-public",
            "schema": {
                "label": "EducationCredentialV1"
            }
        }),

        valid_from: 1_786_387_200,

        valid_until: 1_900_000_000,

        verification_method: VerificationMethodId::new(
            "did:web:university.example#credential-definition-key",
        )
        .unwrap(),
    }
}

fn did_document(
    did_value: &str,
    key: &Ed25519SigningKey,
    allow_assertion: bool,
    allow_authentication: bool,
) -> DidDocument {
    let did = Did::new(did_value).unwrap();

    let verification_method =
        VerificationMethodId::new(format!("{did_value}#credential-definition-key")).unwrap();

    let public_key: PublicKeyJwk = key.public_key().to_jwk();

    let reference =
        VerificationRelationshipEntry::Reference(verification_method.as_str().to_owned());

    DidDocument {
        id: did.clone(),

        verification_method: vec![VerificationMethod {
            id: verification_method,

            method_type: "JsonWebKey2020".to_owned(),

            controller: did,

            public_key_jwk: public_key,
        }],

        authentication: if allow_authentication {
            vec![reference.clone()]
        } else {
            vec![]
        },

        assertion_method: if allow_assertion {
            vec![reference]
        } else {
            vec![]
        },
    }
}

#[test]
fn valid_authenticated_definition_is_accepted() {
    let key = signing_key(7);

    let definition = definition();

    let envelope = sign_issuer_definition(definition.clone(), &key).unwrap();

    let document = did_document("did:web:university.example", &key, true, false);

    let authenticated =
        authenticate_issuer_definition(&envelope, &document, VERIFICATION_TIME).unwrap();

    assert_eq!(authenticated.definition(), &definition);

    assert_eq!(authenticated.digest(), &envelope.definition_digest);
}

#[test]
fn wrong_did_document_is_rejected() {
    let key = signing_key(7);

    let envelope = sign_issuer_definition(definition(), &key).unwrap();

    let wrong_document = did_document("did:web:attacker.example", &key, true, false);

    assert!(matches!(
        authenticate_issuer_definition(&envelope, &wrong_document, VERIFICATION_TIME,),
        Err(IssuerDefinitionError::IssuerDidMismatch { .. })
    ));
}

#[test]
fn wrong_ed25519_key_is_rejected() {
    let issuer_signing_key = signing_key(7);

    let unrelated_key = signing_key(9);

    let envelope = sign_issuer_definition(definition(), &issuer_signing_key).unwrap();

    let document = did_document("did:web:university.example", &unrelated_key, true, false);

    assert_eq!(
        authenticate_issuer_definition(&envelope, &document, VERIFICATION_TIME,).unwrap_err(),
        IssuerDefinitionError::SignatureInvalid
    );
}

#[test]
fn key_authorized_only_for_authentication_cannot_sign_issuer_definition() {
    let key = signing_key(7);

    let envelope = sign_issuer_definition(definition(), &key).unwrap();

    let document = did_document("did:web:university.example", &key, false, true);

    assert!(matches!(
        authenticate_issuer_definition(&envelope, &document, VERIFICATION_TIME,),
        Err(IssuerDefinitionError::Did(
            did_resolver::DidResolverError::WrongVerificationRelationship {
                relationship: "assertionMethod",
                ..
            }
        ))
    ));
}

#[test]
fn substituted_definition_digest_is_rejected() {
    let key = signing_key(7);

    let mut envelope = sign_issuer_definition(definition(), &key).unwrap();

    envelope.definition_digest =
        IssuerDefinitionDigest::new(encode_issuer_definition_digest(&[0xAA; 32])).unwrap();

    let document = did_document("did:web:university.example", &key, true, false);

    assert_eq!(
        authenticate_issuer_definition(&envelope, &document, VERIFICATION_TIME,).unwrap_err(),
        IssuerDefinitionError::DefinitionDigestMismatch
    );
}

#[test]
fn definition_body_changed_after_signing_is_rejected() {
    let key = signing_key(7);

    let mut envelope = sign_issuer_definition(definition(), &key).unwrap();

    envelope.definition.valid_until += 1;

    let document = did_document("did:web:university.example", &key, true, false);

    assert_eq!(
        authenticate_issuer_definition(&envelope, &document, VERIFICATION_TIME,).unwrap_err(),
        IssuerDefinitionError::DefinitionDigestMismatch
    );
}
