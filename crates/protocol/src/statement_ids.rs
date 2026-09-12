//! frozen statement identifiers used by the compound v1 presentation
//!
//! statement ids participate in the presentation transcript and connect proof
//! statements to each other. they are protocol values rather than display
//! labels and must never be generated from ui text or random data.

/// signature proof for the education credential.
pub const SIG_EDUCATION: &str = "sig.education";

/// signature proof for the employment credential.
pub const SIG_EMPLOYMENT: &str = "sig.employment";

/// equality proof joining the two hidden holder link secret claims.
pub const EQ_HOLDER_LINK_SECRET: &str = "eq.holder_link_secret";

/// exact number of statements in the mandatory compound v1 relation.
pub const CORE_STATEMENT_COUNT: usize = 15;

/// Optional M9 non-revocation proof for the education credential.
pub const REVOCATION_EDUCATION: &str = "revocation.education";

/// Optional M9 non-revocation proof for the employment credential.
pub const REVOCATION_EMPLOYMENT: &str = "revocation.employment";

/// Core relation = 15 statements.
///
/// M9 B7 appends exactly two revocation statements.
pub const REVOCATION_STATEMENT_COUNT: usize = CORE_STATEMENT_COUNT + 2;

/// one of the six numeric claims that receives a commitment and range proof.
///
/// using an enum makes it impossible for the compiler to accidentally invent a
/// seventh logical name or include `commit.` or `range.` inside the name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RangeLogicalName {
    EducationIscedLevel,
    EmploymentAnnualIncomeInr,
    EducationValidFromDay,
    EducationValidUntilDay,
    EmploymentValidFromDay,
    EmploymentValidUntilDay,
}

impl RangeLogicalName {
    /// canonical range order retained from the validated iteration-4 compiler.
    pub const ALL: [Self; 6] = [
        Self::EducationIscedLevel,
        Self::EmploymentAnnualIncomeInr,
        Self::EducationValidFromDay,
        Self::EducationValidUntilDay,
        Self::EmploymentValidFromDay,
        Self::EmploymentValidUntilDay,
    ];

    /// returns the logical name without any statement prefix.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EducationIscedLevel => "education.isced_level",
            Self::EmploymentAnnualIncomeInr => "employment.annual_income_inr",
            Self::EducationValidFromDay => "education.valid_from_day",
            Self::EducationValidUntilDay => "education.valid_until_day",
            Self::EmploymentValidFromDay => "employment.valid_from_day",
            Self::EmploymentValidUntilDay => "employment.valid_until_day",
        }
    }

    /// exact commitment statement id for this logical range.
    pub const fn commitment_statement_id(self) -> &'static str {
        match self {
            Self::EducationIscedLevel => "commit.education.isced_level",
            Self::EmploymentAnnualIncomeInr => "commit.employment.annual_income_inr",
            Self::EducationValidFromDay => "commit.education.valid_from_day",
            Self::EducationValidUntilDay => "commit.education.valid_until_day",
            Self::EmploymentValidFromDay => "commit.employment.valid_from_day",
            Self::EmploymentValidUntilDay => "commit.employment.valid_until_day",
        }
    }

    /// exact range statement id for this logical range.
    pub const fn range_statement_id(self) -> &'static str {
        match self {
            Self::EducationIscedLevel => "range.education.isced_level",
            Self::EmploymentAnnualIncomeInr => "range.employment.annual_income_inr",
            Self::EducationValidFromDay => "range.education.valid_from_day",
            Self::EducationValidUntilDay => "range.education.valid_until_day",
            Self::EmploymentValidFromDay => "range.employment.valid_from_day",
            Self::EmploymentValidUntilDay => "range.employment.valid_until_day",
        }
    }
}
