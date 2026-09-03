//! did document modelling and bounded network resolution
//!
//! this crate authenticates did key relationships. it deliberately does not
//! decide whether an institution is trusted for any credential profile.

#![forbid(unsafe_code)]

mod did_web;
mod errors;
mod model;

pub use did_web::{DidWebResolver, DidWebResolverConfig, did_web_url};

pub use errors::DidResolverError;

pub use model::{
    DidDocument, PublicKeyJwk, VerificationMethod, VerificationRelationship,
    VerificationRelationshipEntry,
};
