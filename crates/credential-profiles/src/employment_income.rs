//! frozen backend independent semantics for the employment income credential
//!
//! this profile carries one hidden income value and its employment validity
//! interval. all values here describe application semantics rather than credx
//! implementation details.
//!
//! claim order cannot change without incrementing the profile version because
//! the compound proof compiler refers to these claims by exact numeric index.

use crate::indexes;

/// stable application profile identifier.
pub const PROFILE_ID: &str = "EmploymentIncomeCredentialV1";

/// current frozen version of the employment credential profile.
pub const PROFILE_VERSION: u32 = 1;

/// exact number of signed claims in the profile.
pub const CLAIM_COUNT: usize = 6;

/// canonical claim order used by issuance and proof compilation.
pub const CLAIM_LABELS: [&str; CLAIM_COUNT] = [
    "revocation_id",
    "holder_link_secret",
    "annual_income_inr",
    "employment_start_day",
    "valid_from_day",
    "valid_until_day",
];

/// the holder link secret is the only claim the holder supplies blindly.
pub const BLIND_CLAIM_LABELS: [&str; 1] =
    [CLAIM_LABELS[indexes::employment_income::HOLDER_LINK_SECRET]];

/// minimum valid annual income stored by this synthetic credential profile.
pub const ANNUAL_INCOME_INR_MIN: i64 = 0;

/// upper safety bound retained from the validated iteration-4 backend schema.
pub const ANNUAL_INCOME_INR_MAX: i64 = 1_000_000_000_000;

/// supported utc epoch-day range used by employment date claims.
pub const EPOCH_DAY_MIN: i64 = 0;
pub const EPOCH_DAY_MAX: i64 = 100_000;

/// Issuer-authoritative employment values used during credential issuance.
///
/// The holder never supplies these values to the blind issuance endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmploymentIncomeCredentialData {
    pub annual_income_inr: i64,
    pub employment_start_day: i64,
    pub valid_from_day: i64,
    pub valid_until_day: i64,
}

impl EmploymentIncomeCredentialData {
    pub fn validate(&self) -> Result<(), crate::validation::CredentialDataError> {
        crate::validation::validate_employment_income_data(self)
    }
}
