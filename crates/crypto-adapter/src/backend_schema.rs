//! translation between frozen credential profiles and credx credential schemas
//!
//! the project owns claim meaning and order in `credential-profiles`. this
//! module maps those semantics into the pinned credx representation and checks
//! issuer public schemas before any numeric claim index is used by a proof.
//!
//! the validation is intentionally strict because a correctly signed issuer
//! public object with the wrong claim order would otherwise make statement
//! indexes refer to the wrong hidden values.

use credx::{
    claim::{ClaimType, ClaimValidator},
    credential::CredentialSchema,
    issuer::IssuerPublic,
    knox::bbs::BbsScheme,
};

#[cfg(test)]
use credx::credential::ClaimSchema;

use credential_profiles::{education, employment_income};

use crate::CryptoAdapterError;

#[cfg(test)]
const EDUCATION_DESCRIPTION: &str = "PP-DID-ZKP education credential profile";

#[cfg(test)]
const EMPLOYMENT_DESCRIPTION: &str = "PP-DID-ZKP employment and income credential profile";

/// converts an application integer into the backend's signed machine integer.
///
/// the project only supports 64-bit rust targets, but keeping this conversion
/// checked documents the boundary and prevents a future target change from
/// silently truncating a proof bound.
pub(crate) fn to_backend_isize(
    field: &'static str,
    value: i64,
) -> Result<isize, CryptoAdapterError> {
    isize::try_from(value)
        .map_err(|_| CryptoAdapterError::BackendIntegerOutOfRange { field, value })
}

/// validates an education issuer public schema against the frozen profile.
pub(crate) fn education_issuer_schema_matches(
    public: &IssuerPublic<BbsScheme>,
) -> Result<bool, CryptoAdapterError> {
    let ranges = [
        None,
        None,
        Some((
            to_backend_isize("education.isced_level.min", education::ISCED_LEVEL_MIN)?,
            to_backend_isize("education.isced_level.max", education::ISCED_LEVEL_MAX)?,
        )),
        None,
        None,
        Some((
            to_backend_isize("education.graduation_day.min", education::EPOCH_DAY_MIN)?,
            to_backend_isize("education.graduation_day.max", education::EPOCH_DAY_MAX)?,
        )),
        Some((
            to_backend_isize("education.valid_from_day.min", education::EPOCH_DAY_MIN)?,
            to_backend_isize("education.valid_from_day.max", education::EPOCH_DAY_MAX)?,
        )),
        Some((
            to_backend_isize("education.valid_until_day.min", education::EPOCH_DAY_MIN)?,
            to_backend_isize("education.valid_until_day.max", education::EPOCH_DAY_MAX)?,
        )),
    ];

    let claim_types = [
        ClaimType::Revocation,
        ClaimType::Scalar,
        ClaimType::Number,
        ClaimType::Hashed,
        ClaimType::Hashed,
        ClaimType::Number,
        ClaimType::Number,
        ClaimType::Number,
    ];

    Ok(schema_matches(
        &public.schema,
        education::PROFILE_ID,
        &education::CLAIM_LABELS,
        &education::BLIND_CLAIM_LABELS,
        &claim_types,
        &ranges,
    ))
}

/// validates an employment issuer public schema against the frozen profile.
pub(crate) fn employment_issuer_schema_matches(
    public: &IssuerPublic<BbsScheme>,
) -> Result<bool, CryptoAdapterError> {
    let ranges = [
        None,
        None,
        Some((
            to_backend_isize(
                "employment.annual_income_inr.min",
                employment_income::ANNUAL_INCOME_INR_MIN,
            )?,
            to_backend_isize(
                "employment.annual_income_inr.max",
                employment_income::ANNUAL_INCOME_INR_MAX,
            )?,
        )),
        Some((
            to_backend_isize(
                "employment.employment_start_day.min",
                employment_income::EPOCH_DAY_MIN,
            )?,
            to_backend_isize(
                "employment.employment_start_day.max",
                employment_income::EPOCH_DAY_MAX,
            )?,
        )),
        Some((
            to_backend_isize(
                "employment.valid_from_day.min",
                employment_income::EPOCH_DAY_MIN,
            )?,
            to_backend_isize(
                "employment.valid_from_day.max",
                employment_income::EPOCH_DAY_MAX,
            )?,
        )),
        Some((
            to_backend_isize(
                "employment.valid_until_day.min",
                employment_income::EPOCH_DAY_MIN,
            )?,
            to_backend_isize(
                "employment.valid_until_day.max",
                employment_income::EPOCH_DAY_MAX,
            )?,
        )),
    ];

    let claim_types = [
        ClaimType::Revocation,
        ClaimType::Scalar,
        ClaimType::Number,
        ClaimType::Number,
        ClaimType::Number,
        ClaimType::Number,
    ];

    Ok(schema_matches(
        &public.schema,
        employment_income::PROFILE_ID,
        &employment_income::CLAIM_LABELS,
        &employment_income::BLIND_CLAIM_LABELS,
        &claim_types,
        &ranges,
    ))
}

/// checks claim order, type, blind claims and exact numeric validators.
fn schema_matches<const N: usize>(
    schema: &CredentialSchema,
    profile_id: &str,
    labels: &[&str; N],
    blind_labels: &[&str],
    claim_types: &[ClaimType; N],
    ranges: &[Option<(isize, isize)>; N],
) -> bool {
    if schema.label.as_deref() != Some(profile_id) {
        return false;
    }

    if schema.claims.len() != N {
        return false;
    }

    if !schema
        .claim_indices
        .iter()
        .map(String::as_str)
        .eq(labels.iter().copied())
    {
        return false;
    }

    if !schema
        .blind_claims
        .iter()
        .map(String::as_str)
        .eq(blind_labels.iter().copied())
    {
        return false;
    }

    for index in 0..N {
        let claim = &schema.claims[index];

        if claim.label.as_str() != labels[index] {
            return false;
        }

        if claim.claim_type != claim_types[index] {
            return false;
        }

        if !validators_match(&claim.validators, ranges[index]) {
            return false;
        }
    }

    true
}

/// checks the one exact validator shape used by numeric profile claims.
fn validators_match(validators: &[ClaimValidator], expected_range: Option<(isize, isize)>) -> bool {
    match expected_range {
        None => validators.is_empty(),

        Some((expected_min, expected_max)) => match validators {
            [
                ClaimValidator::Range {
                    min: Some(actual_min),
                    max: Some(actual_max),
                },
            ] => *actual_min == expected_min && *actual_max == expected_max,

            _ => false,
        },
    }
}

/// creates the exact education schema used by backend integration tests.
///
/// production issuer creation will later move through the explicit bootstrap
/// module, but the test schema intentionally preserves the validated poc shape.
#[cfg(test)]
pub(crate) fn education_credential_schema() -> Result<CredentialSchema, CryptoAdapterError> {
    let claims = [
        ClaimSchema {
            claim_type: ClaimType::Revocation,
            label: education::CLAIM_LABELS[0].to_owned(),
            print_friendly: false,
            validators: vec![],
        },
        ClaimSchema {
            claim_type: ClaimType::Scalar,
            label: education::CLAIM_LABELS[1].to_owned(),
            print_friendly: false,
            validators: vec![],
        },
        ClaimSchema {
            claim_type: ClaimType::Number,
            label: education::CLAIM_LABELS[2].to_owned(),
            print_friendly: true,
            validators: vec![range_validator(
                "education.isced_level",
                education::ISCED_LEVEL_MIN,
                education::ISCED_LEVEL_MAX,
            )?],
        },
        ClaimSchema {
            claim_type: ClaimType::Hashed,
            label: education::CLAIM_LABELS[3].to_owned(),
            print_friendly: true,
            validators: vec![],
        },
        ClaimSchema {
            claim_type: ClaimType::Hashed,
            label: education::CLAIM_LABELS[4].to_owned(),
            print_friendly: true,
            validators: vec![],
        },
        ClaimSchema {
            claim_type: ClaimType::Number,
            label: education::CLAIM_LABELS[5].to_owned(),
            print_friendly: true,
            validators: vec![range_validator(
                "education.graduation_day",
                education::EPOCH_DAY_MIN,
                education::EPOCH_DAY_MAX,
            )?],
        },
        ClaimSchema {
            claim_type: ClaimType::Number,
            label: education::CLAIM_LABELS[6].to_owned(),
            print_friendly: true,
            validators: vec![range_validator(
                "education.valid_from_day",
                education::EPOCH_DAY_MIN,
                education::EPOCH_DAY_MAX,
            )?],
        },
        ClaimSchema {
            claim_type: ClaimType::Number,
            label: education::CLAIM_LABELS[7].to_owned(),
            print_friendly: true,
            validators: vec![range_validator(
                "education.valid_until_day",
                education::EPOCH_DAY_MIN,
                education::EPOCH_DAY_MAX,
            )?],
        },
    ];

    CredentialSchema::new(
        Some(education::PROFILE_ID),
        Some(EDUCATION_DESCRIPTION),
        &education::BLIND_CLAIM_LABELS,
        &claims,
    )
    .map_err(|_| CryptoAdapterError::BackendSchemaConstructionFailed {
        profile: education::PROFILE_ID,
    })
}

/// creates the exact employment schema used by backend integration tests.
#[cfg(test)]
pub(crate) fn employment_credential_schema() -> Result<CredentialSchema, CryptoAdapterError> {
    let claims = [
        ClaimSchema {
            claim_type: ClaimType::Revocation,
            label: employment_income::CLAIM_LABELS[0].to_owned(),
            print_friendly: false,
            validators: vec![],
        },
        ClaimSchema {
            claim_type: ClaimType::Scalar,
            label: employment_income::CLAIM_LABELS[1].to_owned(),
            print_friendly: false,
            validators: vec![],
        },
        ClaimSchema {
            claim_type: ClaimType::Number,
            label: employment_income::CLAIM_LABELS[2].to_owned(),
            print_friendly: true,
            validators: vec![range_validator(
                "employment.annual_income_inr",
                employment_income::ANNUAL_INCOME_INR_MIN,
                employment_income::ANNUAL_INCOME_INR_MAX,
            )?],
        },
        ClaimSchema {
            claim_type: ClaimType::Number,
            label: employment_income::CLAIM_LABELS[3].to_owned(),
            print_friendly: true,
            validators: vec![range_validator(
                "employment.employment_start_day",
                employment_income::EPOCH_DAY_MIN,
                employment_income::EPOCH_DAY_MAX,
            )?],
        },
        ClaimSchema {
            claim_type: ClaimType::Number,
            label: employment_income::CLAIM_LABELS[4].to_owned(),
            print_friendly: true,
            validators: vec![range_validator(
                "employment.valid_from_day",
                employment_income::EPOCH_DAY_MIN,
                employment_income::EPOCH_DAY_MAX,
            )?],
        },
        ClaimSchema {
            claim_type: ClaimType::Number,
            label: employment_income::CLAIM_LABELS[5].to_owned(),
            print_friendly: true,
            validators: vec![range_validator(
                "employment.valid_until_day",
                employment_income::EPOCH_DAY_MIN,
                employment_income::EPOCH_DAY_MAX,
            )?],
        },
    ];

    CredentialSchema::new(
        Some(employment_income::PROFILE_ID),
        Some(EMPLOYMENT_DESCRIPTION),
        &employment_income::BLIND_CLAIM_LABELS,
        &claims,
    )
    .map_err(|_| CryptoAdapterError::BackendSchemaConstructionFailed {
        profile: employment_income::PROFILE_ID,
    })
}

/// creates one exact inclusive backend number validator.
#[cfg(test)]
fn range_validator(
    field: &'static str,
    min: i64,
    max: i64,
) -> Result<ClaimValidator, CryptoAdapterError> {
    Ok(ClaimValidator::Range {
        min: Some(to_backend_isize(field, min)?),
        max: Some(to_backend_isize(field, max)?),
    })
}
