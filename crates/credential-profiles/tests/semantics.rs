//! protects the backend independent numeric domains of both v1 profiles
//!
//! these are not request thresholds. they describe values a credential itself
//! may contain before a verifier asks for a narrower private predicate.

use credential_profiles::{education, employment_income};

#[test]
fn education_numeric_domains_match_the_frozen_profile() {
    assert_eq!(education::ISCED_LEVEL_MIN, 0);
    assert_eq!(education::ISCED_LEVEL_MAX, 8);

    assert_eq!(education::EPOCH_DAY_MIN, 0);
    assert_eq!(education::EPOCH_DAY_MAX, 100_000);
}

#[test]
fn employment_numeric_domains_match_the_frozen_profile() {
    assert_eq!(employment_income::ANNUAL_INCOME_INR_MIN, 0);

    assert_eq!(employment_income::ANNUAL_INCOME_INR_MAX, 1_000_000_000_000);

    assert_eq!(employment_income::EPOCH_DAY_MIN, 0);
    assert_eq!(employment_income::EPOCH_DAY_MAX, 100_000);
}
