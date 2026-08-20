use credential_profiles::{education, employment_income, indexes, validate_frozen_layout};

#[test]
fn frozen_profile_identifiers_and_claim_counts_match_v1() {
    assert_eq!(education::PROFILE_ID, "EducationCredentialV1");
    assert_eq!(education::PROFILE_VERSION, 1);
    assert_eq!(education::CLAIM_COUNT, 8);

    assert_eq!(
        employment_income::PROFILE_ID,
        "EmploymentIncomeCredentialV1"
    );
    assert_eq!(employment_income::PROFILE_VERSION, 1);
    assert_eq!(employment_income::CLAIM_COUNT, 6);
}

#[test]
fn education_claim_layout_matches_v1() {
    assert_eq!(
        education::CLAIM_LABELS,
        [
            "revocation_id",
            "holder_link_secret",
            "isced_level",
            "degree_name",
            "field_of_study",
            "graduation_day",
            "valid_from_day",
            "valid_until_day",
        ]
    );

    assert_eq!(indexes::education::ALL, [0, 1, 2, 3, 4, 5, 6, 7]);
}

#[test]
fn employment_income_claim_layout_matches_v1() {
    assert_eq!(
        employment_income::CLAIM_LABELS,
        [
            "revocation_id",
            "holder_link_secret",
            "annual_income_inr",
            "employment_start_day",
            "valid_from_day",
            "valid_until_day",
        ]
    );

    assert_eq!(indexes::employment_income::ALL, [0, 1, 2, 3, 4, 5]);
}

#[test]
fn holder_link_secret_is_index_one_in_both_profiles() {
    assert_eq!(indexes::education::HOLDER_LINK_SECRET, 1);
    assert_eq!(indexes::employment_income::HOLDER_LINK_SECRET, 1);

    assert_eq!(
        indexes::education::HOLDER_LINK_SECRET,
        indexes::employment_income::HOLDER_LINK_SECRET
    );
}

#[test]
fn frozen_layout_runtime_validation_passes() {
    validate_frozen_layout().expect("frozen v1 credential layouts must be valid");
}
