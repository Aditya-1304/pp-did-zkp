//! exact domain strings used to derive commitment generators
//!
//! the pinned backend hashes these bytes into curve generators. changing one
//! byte therefore changes the proof relation, so these strings live in the
//! shared protocol crate instead of the crypto adapter.

use crate::statement_ids::RangeLogicalName;

/// exact domain used for the hidden message generator of a range commitment.
pub const fn range_message_generator_domain(name: RangeLogicalName) -> &'static str {
    match name {
        RangeLogicalName::EducationIscedLevel => "PPDIDZKP-V1:commit:education.isced_level:message",
        RangeLogicalName::EmploymentAnnualIncomeInr => {
            "PPDIDZKP-V1:commit:employment.annual_income_inr:message"
        }
        RangeLogicalName::EducationValidFromDay => {
            "PPDIDZKP-V1:commit:education.valid_from_day:message"
        }
        RangeLogicalName::EducationValidUntilDay => {
            "PPDIDZKP-V1:commit:education.valid_until_day:message"
        }
        RangeLogicalName::EmploymentValidFromDay => {
            "PPDIDZKP-V1:commit:employment.valid_from_day:message"
        }
        RangeLogicalName::EmploymentValidUntilDay => {
            "PPDIDZKP-V1:commit:employment.valid_until_day:message"
        }
    }
}

/// exact domain used for the random blinder generator of a range commitment.
pub const fn range_blinder_generator_domain(name: RangeLogicalName) -> &'static str {
    match name {
        RangeLogicalName::EducationIscedLevel => "PPDIDZKP-V1:commit:education.isced_level:blinder",
        RangeLogicalName::EmploymentAnnualIncomeInr => {
            "PPDIDZKP-V1:commit:employment.annual_income_inr:blinder"
        }
        RangeLogicalName::EducationValidFromDay => {
            "PPDIDZKP-V1:commit:education.valid_from_day:blinder"
        }
        RangeLogicalName::EducationValidUntilDay => {
            "PPDIDZKP-V1:commit:education.valid_until_day:blinder"
        }
        RangeLogicalName::EmploymentValidFromDay => {
            "PPDIDZKP-V1:commit:employment.valid_from_day:blinder"
        }
        RangeLogicalName::EmploymentValidUntilDay => {
            "PPDIDZKP-V1:commit:employment.valid_until_day:blinder"
        }
    }
}
