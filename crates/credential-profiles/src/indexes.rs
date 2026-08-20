pub mod education {
    pub const REVOCATION_ID: usize = 0;
    pub const HOLDER_LINK_SECRET: usize = 1;
    pub const ISCED_LEVEL: usize = 2;
    pub const DEGREE_NAME: usize = 3;
    pub const FIELD_OF_STUDY: usize = 4;
    pub const GRADUATION_DAY: usize = 5;
    pub const VALID_FROM_DAY: usize = 6;
    pub const VALID_UNTIL_DAY: usize = 7;

    pub const ALL: [usize; 8] = [
        REVOCATION_ID,
        HOLDER_LINK_SECRET,
        ISCED_LEVEL,
        DEGREE_NAME,
        FIELD_OF_STUDY,
        GRADUATION_DAY,
        VALID_FROM_DAY,
        VALID_UNTIL_DAY,
    ];
}

pub mod employment_income {
    pub const REVOCATION_ID: usize = 0;
    pub const HOLDER_LINK_SECRET: usize = 1;
    pub const ANNUAL_INCOME_INR: usize = 2;
    pub const EMPLOYMENT_START_DAY: usize = 3;
    pub const VALID_FROM_DAY: usize = 4;
    pub const VALID_UNTIL_DAY: usize = 5;

    pub const ALL: [usize; 6] = [
        REVOCATION_ID,
        HOLDER_LINK_SECRET,
        ANNUAL_INCOME_INR,
        EMPLOYMENT_START_DAY,
        VALID_FROM_DAY,
        VALID_UNTIL_DAY,
    ];
}
