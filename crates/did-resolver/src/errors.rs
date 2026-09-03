//! stable did parsing and resolution failures

use thiserror::Error;

/// errors produced while validating or resolving project did documents.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DidResolverError {
    #[error("unsupported did method: {did}")]
    UnsupportedDidMethod { did: String },

    #[error("invalid did:web identifier: {did}")]
    InvalidDidWebIdentifier { did: String },

    #[error("ip literal did:web hosts are not allowed outside explicit test mode")]
    IpAddressHostNotAllowed,

    #[error("did:web target resolves to a non-public network address: {host}")]
    PrivateNetworkTarget { host: String },

    #[error("did resolution failed")]
    ResolutionFailed,

    #[error("did endpoint returned unexpected http status {status}")]
    UnexpectedHttpStatus { status: u16 },

    #[error("did document exceeded maximum response size of {limit} bytes")]
    DidDocumentTooLarge { limit: usize },

    #[error("resolved did document is malformed")]
    MalformedDidDocument,

    #[error("resolved did document id mismatch: expected {expected}, got {found}")]
    DidDocumentIdMismatch { expected: String, found: String },

    #[error("duplicate verification method id: {id}")]
    DuplicateVerificationMethod { id: String },

    #[error("invalid verification method id: {id}")]
    InvalidVerificationMethodId { id: String },

    #[error("verification method {id} is controlled by {controller}, not {expected_controller}")]
    VerificationMethodControllerMismatch {
        id: String,
        controller: String,
        expected_controller: String,
    },

    #[error("verification method {id} is malformed")]
    MalformedVerificationMethod { id: String },

    #[error("verification relationship references unknown method {id}")]
    MissingVerificationMethod { id: String },

    #[error("verification method {verification_method} is not authorized for {relationship}")]
    WrongVerificationRelationship {
        verification_method: String,
        relationship: &'static str,
    },

    #[error("did resolver cache is unavailable")]
    CacheUnavailable,
}
