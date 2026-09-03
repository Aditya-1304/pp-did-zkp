//! did-authenticated issuer credential-definition layer
//!
//! this crate proves who authenticated a definition. contextual verifier trust
//! is intentionally implemented in the separate `trust-policy` crate.

#![forbid(unsafe_code)]

mod definition;
mod ed25519;
mod errors;

pub use definition::{
    AuthenticatedIssuerDefinition, authenticate_issuer_definition, sign_issuer_definition,
    validate_definition_semantics,
};

pub use ed25519::{Ed25519PublicKey, Ed25519SigningKey};

pub use errors::IssuerDefinitionError;
