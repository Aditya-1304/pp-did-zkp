//! isolated integration boundary around the pinned anonymous credential backend
//!
//! no application crate should import credx directly. this crate translates
//! frozen project semantics into backend schemas, statements and presentations
//! while keeping backend types out of domain, service and ui interfaces.
//!
//! the current slice implements trusted public-material parsing and the
//! deterministic compound presentation schema compiler. proof creation,
//! serialization and hostile presentation decoding arrive in the next slice.

#![forbid(unsafe_code)]

#[cfg(not(target_pointer_width = "64"))]
compile_error!("pp-did-zkp crypto adapter requires a 64-bit rust target");

mod backend_schema;
mod errors;
mod issuer_public;
mod statement_compiler;

pub use errors::CryptoAdapterError;

pub use issuer_public::BbsIssuerPublic;

pub use statement_compiler::{CompiledPresentationSchema, compile_presentation_schema};
