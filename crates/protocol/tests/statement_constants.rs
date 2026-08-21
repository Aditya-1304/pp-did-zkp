//! golden tests for every cryptographically relevant statement name
//!
//! these strings are intentionally duplicated here. the test is useful only if
//! it compares implementation constants against independently written expected
//! values instead of deriving the expectation from the implementation itself.

use std::collections::BTreeSet;

use protocol::{
    CORE_STATEMENT_COUNT, EQ_HOLDER_LINK_SECRET, RangeLogicalName, SIG_EDUCATION, SIG_EMPLOYMENT,
    range_blinder_generator_domain, range_message_generator_domain,
};

#[test]
fn signature_and_equality_ids_match_v1() {
    assert_eq!(SIG_EDUCATION, "sig.education");

    assert_eq!(SIG_EMPLOYMENT, "sig.employment");

    assert_eq!(EQ_HOLDER_LINK_SECRET, "eq.holder_link_secret");
}

#[test]
fn range_logical_names_and_statement_ids_match_v1() {
    let expected = [
        (
            "education.isced_level",
            "commit.education.isced_level",
            "range.education.isced_level",
        ),
        (
            "employment.annual_income_inr",
            "commit.employment.annual_income_inr",
            "range.employment.annual_income_inr",
        ),
        (
            "education.valid_from_day",
            "commit.education.valid_from_day",
            "range.education.valid_from_day",
        ),
        (
            "education.valid_until_day",
            "commit.education.valid_until_day",
            "range.education.valid_until_day",
        ),
        (
            "employment.valid_from_day",
            "commit.employment.valid_from_day",
            "range.employment.valid_from_day",
        ),
        (
            "employment.valid_until_day",
            "commit.employment.valid_until_day",
            "range.employment.valid_until_day",
        ),
    ];

    for (name, expected) in RangeLogicalName::ALL.iter().zip(expected) {
        assert_eq!(name.as_str(), expected.0);

        assert_eq!(name.commitment_statement_id(), expected.1);

        assert_eq!(name.range_statement_id(), expected.2);
    }
}

#[test]
fn all_twelve_generator_domains_match_v1() {
    let expected = [
        (
            "PPDIDZKP-V1:commit:education.isced_level:message",
            "PPDIDZKP-V1:commit:education.isced_level:blinder",
        ),
        (
            "PPDIDZKP-V1:commit:employment.annual_income_inr:message",
            "PPDIDZKP-V1:commit:employment.annual_income_inr:blinder",
        ),
        (
            "PPDIDZKP-V1:commit:education.valid_from_day:message",
            "PPDIDZKP-V1:commit:education.valid_from_day:blinder",
        ),
        (
            "PPDIDZKP-V1:commit:education.valid_until_day:message",
            "PPDIDZKP-V1:commit:education.valid_until_day:blinder",
        ),
        (
            "PPDIDZKP-V1:commit:employment.valid_from_day:message",
            "PPDIDZKP-V1:commit:employment.valid_from_day:blinder",
        ),
        (
            "PPDIDZKP-V1:commit:employment.valid_until_day:message",
            "PPDIDZKP-V1:commit:employment.valid_until_day:blinder",
        ),
    ];

    for (name, expected) in RangeLogicalName::ALL.iter().zip(expected) {
        assert_eq!(range_message_generator_domain(*name), expected.0);

        assert_eq!(range_blinder_generator_domain(*name), expected.1);
    }
}

#[test]
fn every_core_statement_id_is_unique() {
    let mut ids = BTreeSet::new();

    assert!(ids.insert(SIG_EDUCATION));
    assert!(ids.insert(SIG_EMPLOYMENT));
    assert!(ids.insert(EQ_HOLDER_LINK_SECRET));

    for name in RangeLogicalName::ALL {
        assert!(ids.insert(name.commitment_statement_id()));

        assert!(ids.insert(name.range_statement_id()));
    }

    assert_eq!(ids.len(), CORE_STATEMENT_COUNT);
}
