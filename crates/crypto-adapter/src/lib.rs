//! isolated integration boundary around the pinned anonymous credential backend
//!
//! no application crate imports credx or blsful directly. this crate translates
//! frozen project semantics into backend schemas, issuance operations and proof
//! structures.

#![forbid(unsafe_code)]

#[cfg(not(target_pointer_width = "64"))]
compile_error!("pp-did-zkp crypto adapter requires a 64-bit rust target");

mod backend_schema;
mod benchmark;
mod blind_issuance;
mod errors;
mod issuer;
mod issuer_public;
mod presentation;
mod revocation;
mod statement_compiler;

pub use benchmark::{
    BenchmarkProofScenario, FULL_DISCLOSURE_BASELINE_VERSION, create_benchmark_presentation,
    create_full_disclosure_baseline, verify_benchmark_presentation,
    verify_full_disclosure_baseline,
};

pub use blind_issuance::{
    BbsCredential, BlindRequestContinuation, HolderLinkSecret, PreparedBlindRequest,
    blind_issue_education, blind_issue_employment, finalize_blind_credential,
    prepare_education_blind_request, prepare_employment_blind_request,
};

pub use errors::CryptoAdapterError;

pub use issuer::{
    BbsIssuerSecretState, ISSUER_STATE_PLAINTEXT_VERSION, bootstrap_education_issuer,
    bootstrap_employment_issuer,
};

pub use issuer_public::BbsIssuerPublic;

pub use presentation::{
    DecodedPresentation, create_compound_presentation, decode_b7_presentation_bounded,
    decode_presentation_bounded, verify_decoded_b7_presentation, verify_decoded_presentation,
};

pub use revocation::{
    compile_b7_revocation_presentation_schema, compile_revocation_presentation_schema,
    create_b7_revocation_checked_presentation, create_revocation_checked_presentation,
    current_revocation_accumulator, refresh_credential_revocation_witness, revoke_revocation_id,
    verify_b7_revocation_checked_presentation, verify_revocation_checked_presentation,
};

pub use statement_compiler::{
    CompiledPresentationSchema, compile_presentation_schema, validate_request_profile_domains,
};
