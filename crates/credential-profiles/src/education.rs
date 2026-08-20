use crate::indexes;

pub const PROFILE_ID: &str = "EducationCredentialV1";
pub const PROFILE_VERSION: u32 = 1;
pub const CLAIM_COUNT: usize = 8;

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

pub const BLIND_CLAIM_LABELS: [&str; 1] = [CLAIM_LABELS[indexes::education::HOLDER_LINK_SECRET]];
