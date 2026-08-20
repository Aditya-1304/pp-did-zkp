use crate::indexes;

pub const PROFILE_ID: &str = "EmploymentIncomeCredentialV1";
pub const PROFILE_VERSION: u32 = 1;
pub const CLAIM_COUNT: usize = 6;

pub const CLAIM_LABELS: [&str; CLAIM_COUNT] = [
    "revocation_id",
    "holder_link_secret",
    "annual_income_inr",
    "employment_start_day",
    "valid_from_day",
    "valid_until_day",
];

pub const BLIND_CLAIM_LABELS: [&str; 1] =
    [CLAIM_LABELS[indexes::employment_income::HOLDER_LINK_SECRET]];
