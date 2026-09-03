//! contextual verifier trust policy
//!
//! resolving a did proves key-control information. this crate separately answers
//! whether one authenticated definition is accepted for one credential profile.

#![forbid(unsafe_code)]

mod registry;

pub use registry::{
    TrustDecision, TrustRegistry, TrustRegistryError, TrustStatus, TrustedIssuerDefinition,
};
