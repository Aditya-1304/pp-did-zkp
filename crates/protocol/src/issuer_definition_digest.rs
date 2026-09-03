//! deterministic issuer credential-definition hashing
//!
//! definitions are canonicalized with rfc 8785 and prefixed by the exact
//! project domain separator before sha-256.

use domain_model::IssuerCredentialDefinitionV1;

use sha2::{Digest as _, Sha256};

use crate::{
    ProtocolError,
    canonicalization::canonicalize_issuer_definition_v1,
    constants::{ISSUER_DEFINITION_DIGEST_BYTES, ISSUER_DEFINITION_DIGEST_DOMAIN},
    wire::encode_base64url_no_pad,
};

/// exact sha-256 digest of one canonical issuer credential definition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IssuerDefinitionHash([u8; ISSUER_DEFINITION_DIGEST_BYTES]);

impl IssuerDefinitionHash {
    pub const fn from_bytes(bytes: [u8; ISSUER_DEFINITION_DIGEST_BYTES]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; ISSUER_DEFINITION_DIGEST_BYTES] {
        &self.0
    }

    pub const fn into_bytes(self) -> [u8; ISSUER_DEFINITION_DIGEST_BYTES] {
        self.0
    }

    pub fn to_base64url(&self) -> String {
        encode_base64url_no_pad(&self.0)
    }
}

/// reconstructs the exact authenticated definition digest.
pub fn issuer_definition_digest(
    definition: &IssuerCredentialDefinitionV1,
) -> Result<IssuerDefinitionHash, ProtocolError> {
    let canonical = canonicalize_issuer_definition_v1(definition)?;

    let mut hasher = Sha256::new();

    hasher.update(ISSUER_DEFINITION_DIGEST_DOMAIN);

    hasher.update(canonical);

    let bytes: [u8; ISSUER_DEFINITION_DIGEST_BYTES] = hasher.finalize().into();

    Ok(IssuerDefinitionHash::from_bytes(bytes))
}
