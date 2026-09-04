//! frozen backend independent semantics for the education credential
//!
//! this file owns everything about the logical education profile that should
//! stay independent from the anonymous credential backend.
//!
//! claim order is security sensitive because proof statements refer to claims
//! by numeric index. changing the order, profile id or numeric domains requires
//! a credential profile version change and compound proof revalidation.

use crate::indexes;

/// stable application profile identifier.
pub const PROFILE_ID: &str = "EducationCredentialV1";

/// current frozen version of the education credential profile.
pub const PROFILE_VERSION: u32 = 1;

/// exact number of signed claims in the profile.
pub const CLAIM_COUNT: usize = 8;

/// canonical claim order used by issuance and proof compilation.
pub const CLAIM_LABELS: [&str; CLAIM_COUNT] = [
    "revocation_id",
    "holder_link_secret",
    "isced_level",
    "degree_name",
    "field_of_study",
    "graduation_day",
    "valid_from_day",
    "valid_until_day",
];

/// the holder link secret is the only claim the holder supplies blindly.
pub const BLIND_CLAIM_LABELS: [&str; 1] = [CLAIM_LABELS[indexes::education::HOLDER_LINK_SECRET]];

/// complete numeric domain accepted by the credential itself.
///
/// the main verification policy later proves only the narrower 6 through 8
/// interval, but issued credentials may contain any valid isced level.
pub const ISCED_LEVEL_MIN: i64 = 0;
pub const ISCED_LEVEL_MAX: i64 = 8;

/// supported utc epoch-day range used by education date claims.
///
/// this keeps the backend number representation intentionally bounded while
/// covering far more calendar range than the project requires.
pub const EPOCH_DAY_MIN: i64 = 0;
pub const EPOCH_DAY_MAX: i64 = 100_000;

/// Issuer-authoritative education values used during credential issuance.
///
/// Holder-controlled values such as `holder_link_secret` deliberately do not
/// appear here. The service obtains this structure only from its own subject
/// dataset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EducationCredentialData {
    pub isced_level: i64,
    pub degree_name: String,
    pub field_of_study: String,
    pub graduation_day: i64,
    pub valid_from_day: i64,
    pub valid_until_day: i64,
}

impl EducationCredentialData {
    pub fn validate(&self) -> Result<(), crate::validation::CredentialDataError> {
        crate::validation::validate_education_data(self)
    }
}
