#![forbid(unsafe_code)]

mod errors;

pub mod identifiers;
pub mod request_status;
pub mod versions;

pub use errors::{DomainModelError, DomainValueKind};

pub use identifiers::{
    Audience, CredentialProfileId, Did, PolicyId, ProofProfileId, RequestId, VerificationMethodId,
};

pub use request_status::RequestStatus;

pub use versions::{
    CredentialProfileVersion, IssuerDefinitionVersion, PolicyVersion, RequestVersion,
};
