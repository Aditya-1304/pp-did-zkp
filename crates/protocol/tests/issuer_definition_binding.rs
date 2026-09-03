//! golden vectors for the signed issuer credential-definition body
//!
//! these values protect the did-to-credx authentication bridge from accidental
//! canonicalization or domain-separation changes.

use domain_model::{
    CredentialProfileId, CredentialProfileVersion, Did, IssuerCredentialDefinitionV1,
    IssuerDefinitionVersion, ProofProfileId, VerificationMethodId,
};

use protocol::{ProtocolError, canonicalize_issuer_definition_v1, issuer_definition_digest};

use protocol::constants::{CREDX_GIT_REVISION, ISSUER_DEFINITION_VERSION, PROOF_PROFILE};

use serde_json::json;

fn sample_definition() -> IssuerCredentialDefinitionV1 {
    IssuerCredentialDefinitionV1 {
        version: IssuerDefinitionVersion::new(ISSUER_DEFINITION_VERSION).unwrap(),

        issuer_did: Did::new("did:web:university.example").unwrap(),

        credential_profile: CredentialProfileId::new("EducationCredentialV1").unwrap(),

        credential_profile_version: CredentialProfileVersion::new(1),

        proof_suite: ProofProfileId::new(PROOF_PROFILE).unwrap(),

        credx_revision: CREDX_GIT_REVISION.to_owned(),

        issuer_public: json!({
            "id": "issuer-public-001",
            "schema": {
                "label": "EducationCredentialV1"
            }
        }),

        valid_from: 1_786_387_200,

        valid_until: 1_817_923_200,

        verification_method: VerificationMethodId::new(
            "did:web:university.example#credential-definition-key",
        )
        .unwrap(),
    }
}

#[test]
fn issuer_definition_canonical_json_matches_golden_vector() {
    let canonical = canonicalize_issuer_definition_v1(&sample_definition()).unwrap();

    let expected = concat!(
        "{\"credential_profile\":\"EducationCredentialV1\",",
        "\"credential_profile_version\":1,",
        "\"credx_revision\":\"691297a7f9ffcc1f51a5d30741086402d64544c9\",",
        "\"issuer_did\":\"did:web:university.example\",",
        "\"issuer_public\":{\"id\":\"issuer-public-001\",\"schema\":{\"label\":\"EducationCredentialV1\"}},",
        "\"proof_suite\":\"credx-bbs-v1\",",
        "\"valid_from\":1786387200,",
        "\"valid_until\":1817923200,",
        "\"verification_method\":\"did:web:university.example#credential-definition-key\",",
        "\"version\":\"IssuerCredentialDefinitionV1\"}"
    );

    assert_eq!(canonical, expected.as_bytes(),);
}

#[test]
fn issuer_definition_digest_matches_golden_vector() {
    let digest = issuer_definition_digest(&sample_definition()).unwrap();

    assert_eq!(
        digest.to_base64url(),
        "1RB-JPwa64zRXClmjMqCR93UhAdCw0sYyu2h5r3OHDY"
    );
}

#[test]
fn changing_authenticated_definition_material_changes_digest() {
    let original = sample_definition();

    let mut changed = original.clone();

    changed.valid_until += 1;

    assert_ne!(
        issuer_definition_digest(&original,).unwrap(),
        issuer_definition_digest(&changed,).unwrap()
    );
}

#[test]
fn unsafe_integer_inside_issuer_public_is_rejected() {
    let mut definition = sample_definition();

    definition.issuer_public = json!({
        "unsafe": 9_007_199_254_740_992_u64
    });

    assert!(matches!(
        issuer_definition_digest(&definition,),
        Err(ProtocolError::InvalidJcsJsonNumber { .. })
    ));
}
