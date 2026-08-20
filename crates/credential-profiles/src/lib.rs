#![forbid(unsafe_code)]

pub mod education;
pub mod employment_income;
pub mod indexes;
pub mod validation;

pub use validation::{ProfileLayoutError, validate_frozen_layout};
