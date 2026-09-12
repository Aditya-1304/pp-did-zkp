use did_resolver::{DidDocument, VerificationMethod, VerificationRelationshipEntry};

use domain_model::{Did, IssuerDefinitionDigest, RevocationStateV1, VerificationMethodId};

use issuer_definition::{
    Ed25519SigningKey, IssuerDefinitionError, authenticate_revocation_state,
    ensure_revocation_state_not_rollback, sign_revocation_state,
};

use protocol::constants::{REVOCATION_ACCUMULATOR_BYTES, REVOCATION_STATE_VERSION};

const NOW: i64 = 1_800_000_000;

fn definition_digest() -> IssuerDefinitionDigest {
    IssuerDefinitionDigest::new(protocol::encode_issuer_definition_digest(&[0x44; 32])).unwrap()
}

fn identity() -> (Ed25519SigningKey, DidDocument, VerificationMethodId) {
    let did = Did::new("did:web:revocation.example").unwrap();

    let method = VerificationMethodId::new(format!("{}#credential-definition-key", did,)).unwrap();

    let key = Ed25519SigningKey::generate();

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

    (key, document, method)
}

fn state(
    method: VerificationMethodId,
    sequence_number: i64,
    updated_at: i64,
    accumulator_byte: u8,
) -> RevocationStateV1 {
    RevocationStateV1 {
        version: REVOCATION_STATE_VERSION.to_owned(),

        issuer_definition_digest: definition_digest(),

        sequence_number,

        updated_at,

        accumulator: protocol::encode_base64url_no_pad(
            &[accumulator_byte; REVOCATION_ACCUMULATOR_BYTES],
        ),

        signature_verification_method: method,
    }
}

#[test]
fn valid_signed_revocation_state_authenticates() {
    let (key, did, method) = identity();

    let envelope = sign_revocation_state(state(method, 0, NOW - 10, 0x11), &key).unwrap();

    let authenticated =
        authenticate_revocation_state(&envelope, &did, &definition_digest(), NOW).unwrap();

    assert_eq!(authenticated.state().sequence_number, 0,);

    assert_eq!(
        authenticated.state().issuer_definition_digest,
        definition_digest(),
    );
}

#[test]
fn modifying_signed_accumulator_is_rejected() {
    let (key, did, method) = identity();

    let mut envelope = sign_revocation_state(state(method, 3, NOW - 10, 0x11), &key).unwrap();

    envelope.state.accumulator =
        protocol::encode_base64url_no_pad(&[0x22; REVOCATION_ACCUMULATOR_BYTES]);

    assert!(authenticate_revocation_state(&envelope, &did, &definition_digest(), NOW,).is_err());
}

#[test]
fn wrong_definition_digest_is_rejected() {
    let (key, did, method) = identity();

    let envelope = sign_revocation_state(state(method, 2, NOW - 10, 0x11), &key).unwrap();

    let wrong = IssuerDefinitionDigest::new(protocol::encode_issuer_definition_digest(&[0x99; 32]))
        .unwrap();

    assert_eq!(
        authenticate_revocation_state(&envelope, &did, &wrong, NOW,).unwrap_err(),
        IssuerDefinitionError::RevocationStateDefinitionMismatch,
    );
}

#[test]
fn authentication_relationship_cannot_sign_revocation_state() {
    let (key, mut did, method) = identity();

    did.assertion_method.clear();

    did.authentication = vec![VerificationRelationshipEntry::Reference(
        method.as_str().to_owned(),
    )];

    let envelope = sign_revocation_state(state(method, 0, NOW - 10, 0x11), &key).unwrap();

    assert!(authenticate_revocation_state(&envelope, &did, &definition_digest(), NOW,).is_err());
}

#[test]
fn future_state_is_rejected() {
    let (key, did, method) = identity();

    let envelope = sign_revocation_state(state(method, 0, NOW + 1, 0x11), &key).unwrap();

    assert_eq!(
        authenticate_revocation_state(&envelope, &did, &definition_digest(), NOW,).unwrap_err(),
        IssuerDefinitionError::RevocationStateFromFuture,
    );
}

#[test]
fn observed_sequence_cannot_roll_back() {
    let (key, did, method) = identity();

    let newer = sign_revocation_state(state(method.clone(), 8, NOW - 5, 0x22), &key).unwrap();

    let older = sign_revocation_state(state(method, 7, NOW - 10, 0x11), &key).unwrap();

    let newer = authenticate_revocation_state(&newer, &did, &definition_digest(), NOW).unwrap();

    let older = authenticate_revocation_state(&older, &did, &definition_digest(), NOW).unwrap();

    assert_eq!(
        ensure_revocation_state_not_rollback(&newer, &older,).unwrap_err(),
        IssuerDefinitionError::RevocationStateRollback {
            previous: 8,
            candidate: 7,
        },
    );
}
