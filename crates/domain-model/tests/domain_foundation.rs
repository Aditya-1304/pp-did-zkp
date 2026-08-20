use domain_model::{
    Audience, CredentialProfileId, CredentialProfileVersion, Did, DomainModelError,
    DomainValueKind, IssuerDefinitionVersion, PolicyId, PolicyVersion, ProofProfileId, RequestId,
    RequestStatus, RequestVersion, VerificationMethodId,
};

#[test]
fn semantic_string_values_reject_empty_or_whitespace_only_input() {
    assert_eq!(
        RequestId::new("   ").unwrap_err(),
        DomainModelError::EmptyString {
            kind: DomainValueKind::RequestId,
        }
    );

    assert_eq!(
        Did::new("").unwrap_err(),
        DomainModelError::EmptyString {
            kind: DomainValueKind::Did,
        }
    );

    assert_eq!(
        PolicyId::new("\t\n").unwrap_err(),
        DomainModelError::EmptyString {
            kind: DomainValueKind::PolicyId,
        }
    );
}

#[test]
fn semantic_string_values_preserve_exact_non_empty_input() {
    let request_id = RequestId::new("request-001").unwrap();
    let did = Did::new("did:web:verifier.example").unwrap();
    let audience = Audience::new("https://verifier.example").unwrap();

    assert_eq!(request_id.as_str(), "request-001");
    assert_eq!(did.as_str(), "did:web:verifier.example");
    assert_eq!(audience.as_str(), "https://verifier.example");
}

#[test]
fn distinct_domain_string_types_round_trip_through_json() {
    let profile = CredentialProfileId::new("ExampleCredentialV1").unwrap();
    let proof_profile = ProofProfileId::new("example-proof-profile").unwrap();
    let verification_method = VerificationMethodId::new("did:web:example.com#key-1").unwrap();

    let profile_json = serde_json::to_string(&profile).unwrap();
    let proof_profile_json = serde_json::to_string(&proof_profile).unwrap();
    let verification_method_json = serde_json::to_string(&verification_method).unwrap();

    assert_eq!(profile_json, "\"ExampleCredentialV1\"");
    assert_eq!(proof_profile_json, "\"example-proof-profile\"");
    assert_eq!(verification_method_json, "\"did:web:example.com#key-1\"");

    assert_eq!(
        serde_json::from_str::<CredentialProfileId>(&profile_json).unwrap(),
        profile
    );

    assert_eq!(
        serde_json::from_str::<ProofProfileId>(&proof_profile_json).unwrap(),
        proof_profile
    );

    assert_eq!(
        serde_json::from_str::<VerificationMethodId>(&verification_method_json).unwrap(),
        verification_method
    );
}

#[test]
fn json_deserialization_cannot_bypass_non_empty_validation() {
    assert!(serde_json::from_str::<RequestId>("\"\"").is_err());

    assert!(serde_json::from_str::<CredentialProfileId>("\"   \"").is_err());

    assert!(serde_json::from_str::<RequestVersion>("\"\\t\"").is_err());
}

#[test]
fn numeric_version_types_remain_distinct_and_serialize_as_numbers() {
    let credential_profile_version = CredentialProfileVersion::new(7);
    let policy_version = PolicyVersion::new(3);

    assert_eq!(credential_profile_version.get(), 7);
    assert_eq!(policy_version.get(), 3);

    assert_eq!(
        serde_json::to_string(&credential_profile_version).unwrap(),
        "7"
    );

    assert_eq!(serde_json::to_string(&policy_version).unwrap(), "3");
}

#[test]
fn string_version_types_round_trip_without_owning_protocol_constants() {
    let request_version = RequestVersion::new("example-request-version").unwrap();

    let issuer_definition_version =
        IssuerDefinitionVersion::new("example-definition-version").unwrap();

    assert_eq!(
        serde_json::to_string(&request_version).unwrap(),
        "\"example-request-version\""
    );

    assert_eq!(
        serde_json::to_string(&issuer_definition_version).unwrap(),
        "\"example-definition-version\""
    );
}

#[test]
fn request_status_has_stable_uppercase_representation() {
    assert_eq!(
        serde_json::to_string(&RequestStatus::Issued).unwrap(),
        "\"ISSUED\""
    );

    assert_eq!(
        serde_json::to_string(&RequestStatus::Consumed).unwrap(),
        "\"CONSUMED\""
    );

    assert_eq!(
        serde_json::to_string(&RequestStatus::Expired).unwrap(),
        "\"EXPIRED\""
    );

    assert_eq!(
        serde_json::from_str::<RequestStatus>("\"ISSUED\"").unwrap(),
        RequestStatus::Issued
    );
}

#[test]
fn only_frozen_request_status_transitions_are_allowed() {
    assert!(RequestStatus::Issued.can_transition_to(RequestStatus::Consumed));
    assert!(RequestStatus::Issued.can_transition_to(RequestStatus::Expired));

    assert!(!RequestStatus::Consumed.can_transition_to(RequestStatus::Issued));
    assert!(!RequestStatus::Expired.can_transition_to(RequestStatus::Issued));

    assert_eq!(
        RequestStatus::Issued
            .transition_to(RequestStatus::Consumed)
            .unwrap(),
        RequestStatus::Consumed
    );

    assert_eq!(
        RequestStatus::Issued
            .transition_to(RequestStatus::Expired)
            .unwrap(),
        RequestStatus::Expired
    );
}

#[test]
fn terminal_request_states_cannot_be_reopened() {
    assert_eq!(
        RequestStatus::Consumed
            .transition_to(RequestStatus::Issued)
            .unwrap_err(),
        DomainModelError::InvalidRequestStatusTransition {
            from: RequestStatus::Consumed,
            to: RequestStatus::Issued,
        }
    );

    assert_eq!(
        RequestStatus::Expired
            .transition_to(RequestStatus::Issued)
            .unwrap_err(),
        DomainModelError::InvalidRequestStatusTransition {
            from: RequestStatus::Expired,
            to: RequestStatus::Issued,
        }
    );
}
