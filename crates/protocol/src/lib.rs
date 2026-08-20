//! shared deterministic protocol rules used by both holder and verifier
//!
//! this crate owns the application level values that must produce identical
//! bytes and identifiers on both sides of the proof flow.
//!
//! it contains canonicalization, request hashing, strict wire decoding and
//! protocol validation, but no credential backend implementation. only
//! `crypto-adapter` will be allowed to import the anonymous credential backend.

#![forbid(unsafe_code)]

pub mod canonicalization;
pub mod constants;
mod errors;
pub mod request_digest;
pub mod request_validation;
pub mod wire;

pub use canonicalization::{
    canonicalize_request_v1, validate_jcs_integer, validate_request_jcs_integers,
};

pub use errors::ProtocolError;

pub use request_digest::{
    presentation_schema_id, presentation_schema_id_from_digest, request_digest, RequestDigest,
};

pub use request_validation::validate_request_v1;

pub use wire::{
    decode_issuer_definition_digest, decode_request_nonce, encode_base64url_no_pad,
    encode_issuer_definition_digest, encode_request_nonce,
};
