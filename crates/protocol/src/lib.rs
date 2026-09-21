//! shared deterministic protocol rules used by holder, issuers and verifier
//!
//! this crate owns application-level values that must produce identical bytes
//! and identifiers across independently running project components.

#![forbid(unsafe_code)]

pub mod canonicalization;
pub mod constants;
pub mod domain_separation;
mod errors;
pub mod issuer_definition_digest;
pub mod request_digest;
pub mod request_validation;
mod revocation_state;
pub mod statement_ids;
pub mod wire;

pub use canonicalization::{
    canonicalize_issuer_definition_v1, canonicalize_request_b7_v1, canonicalize_request_v1,
    canonicalize_revocation_state_v1, validate_issuer_definition_jcs_integers,
    validate_jcs_integer, validate_request_b7_jcs_integers, validate_request_jcs_integers,
    validate_revocation_state_jcs_integers,
};

pub use domain_separation::{range_blinder_generator_domain, range_message_generator_domain};

pub use errors::ProtocolError;

pub use issuer_definition_digest::{IssuerDefinitionHash, issuer_definition_digest};

pub use request_digest::{
    RequestDigest, presentation_schema_id, presentation_schema_id_b7_v1,
    presentation_schema_id_from_digest, request_digest, request_digest_b7_v1,
};

pub use request_validation::{validate_request_b7_v1, validate_request_v1};

pub use revocation_state::{
    RevocationStateDigest, b7_revocation_presentation_schema_id, revocation_presentation_schema_id,
    revocation_state_digest, validated_revocation_state_digest,
};

pub use statement_ids::{
    CORE_STATEMENT_COUNT, EQ_HOLDER_LINK_SECRET, REVOCATION_EDUCATION, REVOCATION_EMPLOYMENT,
    REVOCATION_STATEMENT_COUNT, RangeLogicalName, SIG_EDUCATION, SIG_EMPLOYMENT,
};

pub use wire::{
    decode_base64url_exact, decode_base64url_no_pad, decode_issuer_definition_digest,
    decode_request_nonce, encode_base64url_no_pad, encode_issuer_definition_digest,
    encode_request_nonce,
};
