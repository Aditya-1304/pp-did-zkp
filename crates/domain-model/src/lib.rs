//! backend independent domain types shared by the project
//!
//! this crate contains semantic values and state only. it must never depend on
//! credx, axum, tauri, sqlite or network specific implementations.
//!
//! higher level crates add protocol validation, crypto behavior, did
//! resolution, trust decisions and persistence around these values.

#![forbid(unsafe_code)]

mod errors;

pub mod identifiers;
pub mod issuer_definition;
pub mod request_status;
pub mod revocation;
pub mod verification_protocol;
pub mod verification_request;
pub mod versions;

pub use errors::{DomainModelError, DomainValueKind};

pub use identifiers::{
    Audience, CredentialProfileId, Did, IssuerDefinitionDigest, PolicyId, ProofProfileId,
    RequestId, RequestNonce, VerificationMethodId,
};

pub use issuer_definition::{
    IssuerCredentialDefinitionV1, IssuerDefinitionEnvelopeV1, IssuerDefinitionSignatureV1,
};

pub use request_status::RequestStatus;

pub use revocation::{RevocationStateEnvelopeV1, RevocationStateSignatureV1, RevocationStateV1};

pub use verification_request::{
    EducationPolicyV1, EmploymentPolicyV1, VerificationPolicyV1, VerificationRequestV1,
    VerifierContextV1,
};

pub use verification_protocol::{
    HolderBindingVerificationResultV1, IssuerVerificationResultV1, PredicateVerificationResultV1,
    PresentationEnvelopeB7V1, PresentationEnvelopeV1, RequestVerificationResultV1,
    RevocationStatus, VerificationRequestB7StateV1, VerificationRequestB7V1,
    VerificationRequestStateV1, VerificationResultV1, VerifierRequestB7EnvelopeV1,
    VerifierRequestEnvelopeV1, VerifierRequestSignatureV1,
};

pub use versions::{
    CredentialProfileVersion, IssuerDefinitionVersion, PolicyVersion, RequestVersion,
};
