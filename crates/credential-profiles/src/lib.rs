#![forbid(unsafe_code)]

pub mod education;
pub mod employment_income;
pub mod indexes;
pub mod validation;

pub use validation::{
    CredentialDataError, ProfileLayoutError, validate_education_data,
    validate_employment_income_data, validate_frozen_layout,
};
