use std::{error::Error, fmt};

use crate::{
    education::{self, EducationCredentialData},
    employment_income::{self, EmploymentIncomeCredentialData},
    indexes,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileLayoutError {
    EducationClaimOrder,
    EducationIndexOrder,
    EmploymentIncomeClaimOrder,
    EmploymentIncomeIndexOrder,
    HolderLinkSecretIndexMismatch,
}

impl fmt::Display for ProfileLayoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EducationClaimOrder => f.write_str(
                "EducationCredentialV1 claim order does not match the frozen v1 protocol",
            ),

            Self::EducationIndexOrder => f.write_str(
                "EducationCredentialV1 claim indexes do not match the frozen v1 protocol",
            ),

            Self::EmploymentIncomeClaimOrder => f.write_str(
                "EmploymentIncomeCredentialV1 claim order does not match the frozen v1 protocol",
            ),

            Self::EmploymentIncomeIndexOrder => f.write_str(
                "EmploymentIncomeCredentialV1 claim indexes do not match the frozen v1 protocol",
            ),

            Self::HolderLinkSecretIndexMismatch => f.write_str(
                "holder_link_secret must remain claim index 1 in both v1 credential profiles",
            ),
        }
    }
}

impl Error for ProfileLayoutError {}

/// semantic failure in issuer-authoritative credential data.
///
/// these failures are evaluated before a backend claim is constructed so an
/// invalid fixture never reaches signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialDataError {
    EmptyText {
        field: &'static str,
    },

    NumberOutOfRange {
        field: &'static str,
        value: i64,
        minimum: i64,
        maximum: i64,
    },

    InvalidValidityWindow {
        profile: &'static str,
        valid_from_day: i64,
        valid_until_day: i64,
    },
}

impl fmt::Display for CredentialDataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyText { field } => {
                write!(f, "{field} must not be empty")
            }

            Self::NumberOutOfRange {
                field,
                value,
                minimum,
                maximum,
            } => {
                write!(
                    f,
                    "{field} is outside the supported range: value={value}, minimum={minimum}, maximum={maximum}"
                )
            }

            Self::InvalidValidityWindow {
                profile,
                valid_from_day,
                valid_until_day,
            } => {
                write!(
                    f,
                    "{profile} validity window is invalid: valid_from_day={valid_from_day}, valid_until_day={valid_until_day}"
                )
            }
        }
    }
}

impl Error for CredentialDataError {}

pub fn validate_frozen_layout() -> Result<(), ProfileLayoutError> {
    const EXPECTED_EDUCATION_LABELS: [&str; 8] = [
        "revocation_id",
        "holder_link_secret",
        "isced_level",
        "degree_name",
        "field_of_study",
        "graduation_day",
        "valid_from_day",
        "valid_until_day",
    ];

    const EXPECTED_EMPLOYMENT_INCOME_LABELS: [&str; 6] = [
        "revocation_id",
        "holder_link_secret",
        "annual_income_inr",
        "employment_start_day",
        "valid_from_day",
        "valid_until_day",
    ];

    if education::CLAIM_LABELS != EXPECTED_EDUCATION_LABELS {
        return Err(ProfileLayoutError::EducationClaimOrder);
    }

    if indexes::education::ALL != [0, 1, 2, 3, 4, 5, 6, 7] {
        return Err(ProfileLayoutError::EducationIndexOrder);
    }

    if employment_income::CLAIM_LABELS != EXPECTED_EMPLOYMENT_INCOME_LABELS {
        return Err(ProfileLayoutError::EmploymentIncomeClaimOrder);
    }

    if indexes::employment_income::ALL != [0, 1, 2, 3, 4, 5] {
        return Err(ProfileLayoutError::EmploymentIncomeIndexOrder);
    }

    if indexes::education::HOLDER_LINK_SECRET != 1
        || indexes::employment_income::HOLDER_LINK_SECRET != 1
        || indexes::education::HOLDER_LINK_SECRET != indexes::employment_income::HOLDER_LINK_SECRET
    {
        return Err(ProfileLayoutError::HolderLinkSecretIndexMismatch);
    }

    Ok(())
}

pub fn validate_education_data(data: &EducationCredentialData) -> Result<(), CredentialDataError> {
    validate_text("education.degree_name", &data.degree_name)?;

    validate_text("education.field_of_study", &data.field_of_study)?;

    validate_number(
        "education.isced_level",
        data.isced_level,
        education::ISCED_LEVEL_MIN,
        education::ISCED_LEVEL_MAX,
    )?;

    validate_number(
        "education.graduation_day",
        data.graduation_day,
        education::EPOCH_DAY_MIN,
        education::EPOCH_DAY_MAX,
    )?;

    validate_number(
        "education.valid_from_day",
        data.valid_from_day,
        education::EPOCH_DAY_MIN,
        education::EPOCH_DAY_MAX,
    )?;

    validate_number(
        "education.valid_until_day",
        data.valid_until_day,
        education::EPOCH_DAY_MIN,
        education::EPOCH_DAY_MAX,
    )?;

    if data.valid_from_day > data.valid_until_day {
        return Err(CredentialDataError::InvalidValidityWindow {
            profile: education::PROFILE_ID,

            valid_from_day: data.valid_from_day,

            valid_until_day: data.valid_until_day,
        });
    }

    Ok(())
}

pub fn validate_employment_income_data(
    data: &EmploymentIncomeCredentialData,
) -> Result<(), CredentialDataError> {
    validate_number(
        "employment.annual_income_inr",
        data.annual_income_inr,
        employment_income::ANNUAL_INCOME_INR_MIN,
        employment_income::ANNUAL_INCOME_INR_MAX,
    )?;

    validate_number(
        "employment.employment_start_day",
        data.employment_start_day,
        employment_income::EPOCH_DAY_MIN,
        employment_income::EPOCH_DAY_MAX,
    )?;

    validate_number(
        "employment.valid_from_day",
        data.valid_from_day,
        employment_income::EPOCH_DAY_MIN,
        employment_income::EPOCH_DAY_MAX,
    )?;

    validate_number(
        "employment.valid_until_day",
        data.valid_until_day,
        employment_income::EPOCH_DAY_MIN,
        employment_income::EPOCH_DAY_MAX,
    )?;

    if data.valid_from_day > data.valid_until_day {
        return Err(CredentialDataError::InvalidValidityWindow {
            profile: employment_income::PROFILE_ID,

            valid_from_day: data.valid_from_day,

            valid_until_day: data.valid_until_day,
        });
    }

    Ok(())
}

fn validate_text(field: &'static str, value: &str) -> Result<(), CredentialDataError> {
    if value.trim().is_empty() {
        return Err(CredentialDataError::EmptyText { field });
    }

    Ok(())
}

fn validate_number(
    field: &'static str,
    value: i64,
    minimum: i64,
    maximum: i64,
) -> Result<(), CredentialDataError> {
    if !(minimum..=maximum).contains(&value) {
        return Err(CredentialDataError::NumberOutOfRange {
            field,
            value,
            minimum,
            maximum,
        });
    }

    Ok(())
}
