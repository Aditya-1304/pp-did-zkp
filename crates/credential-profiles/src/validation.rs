use std::{error::Error, fmt};

use crate::{education, employment_income, indexes};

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
