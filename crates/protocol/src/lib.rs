//! shared deterministic protocol rules used by both holder and verifier
//!
//! this crate owns the application level values that must produce identical
//! bytes, statement names and identifiers on both sides of the proof flow.
//!
//! it contains canonicalization, request hashing, wire rules and domain
//! separation, but no anonymous credential backend implementation.

#![forbid(unsafe_code)]

pub mod canonicalization;
pub mod constants;
pub mod domain_seperation;
mod errors;
pub mod request_digest;
pub mod request_validation;
pub mod statement_ids;
pub mod wire;

pub use canonicalization::{
    canonicalize_request_v1, validate_jcs_integer, validate_request_jcs_integers,
};

pub use domain_seperation::{range_blinder_generator_domain, range_message_generator_domain};

pub use errors::ProtocolError;

pub use request_digest::{
    RequestDigest, presentation_schema_id, presentation_schema_id_from_digest, request_digest,
};

pub use request_validation::validate_request_v1;

pub use statement_ids::{
    CORE_STATEMENT_COUNT, EQ_HOLDER_LINK_SECRET, RangeLogicalName, SIG_EDUCATION, SIG_EMPLOYMENT,
};

pub use wire::{
    decode_issuer_definition_digest, decode_request_nonce, encode_base64url_no_pad,
    encode_issuer_definition_digest, encode_request_nonce,
};
