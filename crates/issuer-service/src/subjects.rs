use std::{collections::BTreeMap, fs, path::Path};

use credential_profiles::{
    education::EducationCredentialData, employment_income::EmploymentIncomeCredentialData,
};

use serde::Deserialize;

use crate::{IssuerServiceError, IssuerServiceRole};

#[derive(Clone, Debug)]
pub(crate) enum SubjectData {
    Education(EducationCredentialData),

    Employment(EmploymentIncomeCredentialData),
}

#[derive(Clone, Debug)]
pub(crate) struct SubjectStore {
    entries: BTreeMap<String, SubjectEntry>,
}

#[derive(Clone, Debug)]
struct SubjectEntry {
    demo_auth_code: String,

    data: SubjectData,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UniversitySubjectRecord {
    local_subject_ref: String,

    demo_auth_code: String,

    degree_name: String,

    field_of_study: String,

    isced_level: i64,

    graduation_day: i64,

    valid_from_day: i64,

    valid_until_day: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmployerSubjectRecord {
    local_subject_ref: String,

    demo_auth_code: String,

    annual_income_inr: i64,

    employment_start_day: i64,

    valid_from_day: i64,

    valid_until_day: i64,
}

impl SubjectStore {
    pub(crate) fn load(role: IssuerServiceRole, path: &Path) -> Result<Self, IssuerServiceError> {
        let bytes = fs::read(path).map_err(|_| IssuerServiceError::SubjectFixtureInvalid)?;

        match role {
            IssuerServiceRole::University => {
                let records = serde_json::from_slice::<Vec<UniversitySubjectRecord>>(&bytes)
                    .map_err(|_| IssuerServiceError::SubjectFixtureInvalid)?;

                Self::from_university(records)
            }

            IssuerServiceRole::Employer => {
                let records = serde_json::from_slice::<Vec<EmployerSubjectRecord>>(&bytes)
                    .map_err(|_| IssuerServiceError::SubjectFixtureInvalid)?;

                Self::from_employer(records)
            }
        }
    }

    pub(crate) fn authenticate(&self, subject_ref: &str, auth_code: &str) -> Option<SubjectData> {
        let entry = self.entries.get(subject_ref)?;

        if entry.demo_auth_code != auth_code {
            return None;
        }

        Some(entry.data.clone())
    }

    fn from_university(records: Vec<UniversitySubjectRecord>) -> Result<Self, IssuerServiceError> {
        let mut entries = BTreeMap::new();

        for record in records {
            if record.local_subject_ref.trim().is_empty() || record.demo_auth_code.trim().is_empty()
            {
                return Err(IssuerServiceError::SubjectFixtureInvalid);
            }

            let data = EducationCredentialData {
                isced_level: record.isced_level,

                degree_name: record.degree_name,

                field_of_study: record.field_of_study,

                graduation_day: record.graduation_day,

                valid_from_day: record.valid_from_day,

                valid_until_day: record.valid_until_day,
            };

            data.validate()
                .map_err(|_| IssuerServiceError::SubjectFixtureInvalid)?;

            if entries
                .insert(
                    record.local_subject_ref,
                    SubjectEntry {
                        demo_auth_code: record.demo_auth_code,

                        data: SubjectData::Education(data),
                    },
                )
                .is_some()
            {
                return Err(IssuerServiceError::SubjectFixtureInvalid);
            }
        }

        Ok(Self { entries })
    }

    fn from_employer(records: Vec<EmployerSubjectRecord>) -> Result<Self, IssuerServiceError> {
        let mut entries = BTreeMap::new();

        for record in records {
            if record.local_subject_ref.trim().is_empty() || record.demo_auth_code.trim().is_empty()
            {
                return Err(IssuerServiceError::SubjectFixtureInvalid);
            }

            let data = EmploymentIncomeCredentialData {
                annual_income_inr: record.annual_income_inr,

                employment_start_day: record.employment_start_day,

                valid_from_day: record.valid_from_day,

                valid_until_day: record.valid_until_day,
            };

            data.validate()
                .map_err(|_| IssuerServiceError::SubjectFixtureInvalid)?;

            if entries
                .insert(
                    record.local_subject_ref,
                    SubjectEntry {
                        demo_auth_code: record.demo_auth_code,

                        data: SubjectData::Employment(data),
                    },
                )
                .is_some()
            {
                return Err(IssuerServiceError::SubjectFixtureInvalid);
            }
        }

        Ok(Self { entries })
    }
}
