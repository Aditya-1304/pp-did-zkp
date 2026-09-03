use domain_model::{
    CredentialProfileId, CredentialProfileVersion, Did, IssuerCredentialDefinitionV1,
    IssuerDefinitionDigest, IssuerDefinitionVersion, ProofProfileId, VerificationMethodId,
};

use serde_json::json;

use trust_policy::{TrustDecision, TrustRegistry, TrustStatus, TrustedIssuerDefinition};

fn definition() -> IssuerCredentialDefinitionV1 {
    IssuerCredentialDefinitionV1 {
        version: IssuerDefinitionVersion::new("IssuerCredentialDefinitionV1").unwrap(),

        issuer_did: Did::new("did:web:university.example").unwrap(),

        credential_profile: CredentialProfileId::new("EducationCredentialV1").unwrap(),

        credential_profile_version: CredentialProfileVersion::new(1),

        proof_suite: ProofProfileId::new("credx-bbs-v1").unwrap(),

        credx_revision: "691297a7f9ffcc1f51a5d30741086402d64544c9".to_owned(),

        issuer_public: json!({
            "id": "frozen-public"
        }),

        valid_from: 1_700_000_000,

        valid_until: 1_900_000_000,

        verification_method: VerificationMethodId::new(
            "did:web:university.example#credential-definition-key",
        )
        .unwrap(),
    }
}

fn digest(byte: u8) -> IssuerDefinitionDigest {
    IssuerDefinitionDigest::new(protocol_like_base64url(&[byte; 32])).unwrap()
}

fn protocol_like_base64url(bytes: &[u8]) -> String {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    URL_SAFE_NO_PAD.encode(bytes)
}

fn active_entry(definition_digest: IssuerDefinitionDigest) -> TrustedIssuerDefinition {
    TrustedIssuerDefinition {
        issuer_did: Did::new("did:web:university.example").unwrap(),

        credential_profile: CredentialProfileId::new("EducationCredentialV1").unwrap(),

        credential_profile_version: CredentialProfileVersion::new(1),

        issuer_definition_digest: definition_digest,

        verification_method_id: VerificationMethodId::new(
            "did:web:university.example#credential-definition-key",
        )
        .unwrap(),

        trust_status: TrustStatus::Active,

        trust_valid_from: 1_700_000_000,

        trust_valid_until: Some(1_900_000_000),
    }
}

#[test]
fn exact_active_definition_is_trusted() {
    let digest = digest(0x11);

    let registry = TrustRegistry::new([active_entry(digest.clone())]).unwrap();

    assert_eq!(
        registry.evaluate(&definition(), &digest, 1_800_000_000,),
        TrustDecision::Trusted
    );
}

#[test]
fn resolvable_but_unconfigured_definition_is_not_trusted() {
    let configured = digest(0x11);

    let unconfigured = digest(0x22);

    let registry = TrustRegistry::new([active_entry(configured)]).unwrap();

    assert_eq!(
        registry.evaluate(&definition(), &unconfigured, 1_800_000_000,),
        TrustDecision::NotConfigured
    );
}

#[test]
fn suspended_definition_is_not_trusted() {
    let digest = digest(0x11);

    let mut entry = active_entry(digest.clone());

    entry.trust_status = TrustStatus::Suspended;

    let registry = TrustRegistry::new([entry]).unwrap();

    assert_eq!(
        registry.evaluate(&definition(), &digest, 1_800_000_000,),
        TrustDecision::Suspended
    );
}

#[test]
fn revoked_definition_is_not_trusted() {
    let digest = digest(0x11);

    let mut entry = active_entry(digest.clone());

    entry.trust_status = TrustStatus::Revoked;

    let registry = TrustRegistry::new([entry]).unwrap();

    assert_eq!(
        registry.evaluate(&definition(), &digest, 1_800_000_000,),
        TrustDecision::Revoked
    );
}
