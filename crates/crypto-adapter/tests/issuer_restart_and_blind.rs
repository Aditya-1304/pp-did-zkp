use credential_profiles::{
    education::EducationCredentialData, employment_income::EmploymentIncomeCredentialData,
};

use crypto_adapter::{
    BbsIssuerSecretState, HolderLinkSecret, blind_issue_education, blind_issue_employment,
    bootstrap_education_issuer, bootstrap_employment_issuer, finalize_blind_credential,
    prepare_education_blind_request, prepare_employment_blind_request,
};

#[test]
fn restored_issuers_can_blind_issue_both_profiles_using_one_holder_secret() {
    let (education_public, education_state) = bootstrap_education_issuer().unwrap();

    let (employment_public, employment_state) = bootstrap_employment_issuer().unwrap();

    let education_json = education_state.to_versioned_json().unwrap();

    let employment_json = employment_state.to_versioned_json().unwrap();

    let mut education_state =
        BbsIssuerSecretState::from_versioned_json(&education_json, &education_public).unwrap();

    let mut employment_state =
        BbsIssuerSecretState::from_versioned_json(&employment_json, &employment_public).unwrap();

    let holder_secret = HolderLinkSecret::generate();

    let education_request =
        prepare_education_blind_request(&education_public, &holder_secret).unwrap();

    let (education_request, education_continuation) = education_request.into_parts();

    let education_response = blind_issue_education(
        &mut education_state,
        &education_request,
        "edu-rev-000001",
        &EducationCredentialData {
            isced_level: 6,

            degree_name: "B.Tech".to_owned(),

            field_of_study: "Computer Engineering".to_owned(),

            graduation_day: 20_300,

            valid_from_day: 20_454,

            valid_until_day: 20_818,
        },
    )
    .unwrap();

    let education = finalize_blind_credential(&education_response, education_continuation).unwrap();

    let employment_request =
        prepare_employment_blind_request(&employment_public, &holder_secret).unwrap();

    let (employment_request, employment_continuation) = employment_request.into_parts();

    let employment_response = blind_issue_employment(
        &mut employment_state,
        &employment_request,
        "emp-rev-000001",
        &EmploymentIncomeCredentialData {
            annual_income_inr: 1_200_000,

            employment_start_day: 20_500,

            valid_from_day: 20_454,

            valid_until_day: 20_818,
        },
    )
    .unwrap();

    let employment =
        finalize_blind_credential(&employment_response, employment_continuation).unwrap();

    assert!(!education.to_json_vec().unwrap().is_empty());

    assert!(!employment.to_json_vec().unwrap().is_empty());

    let education_state_after_issue = education_state.to_versioned_json().unwrap();

    let employment_state_after_issue = employment_state.to_versioned_json().unwrap();

    BbsIssuerSecretState::from_versioned_json(&education_state_after_issue, &education_public)
        .unwrap();

    BbsIssuerSecretState::from_versioned_json(&employment_state_after_issue, &employment_public)
        .unwrap();
}
