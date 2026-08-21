//! opaque wrapper around the pinned backend issuer public snapshot
//!
//! application crates must not import `credx::IssuerPublic` directly. they can
//! store or transport its serialized public representation and ask this adapter
//! to decode it into the backend type.
//!
//! this object contains public verification material only. issuer secret state
//! is a different object and will receive a separate encrypted persistence path.

use credx::{issuer::IssuerPublic, knox::bbs::BbsScheme};

use crate::CryptoAdapterError;

/// parsed public verification material for one bbs issuer.
///
/// the inner credx type stays crate private so backend types cannot leak into
/// issuer, verifier, wallet or ui interfaces.
#[derive(Clone, Debug)]
pub struct BbsIssuerPublic {
    pub(crate) inner: IssuerPublic<BbsScheme>,
}

impl BbsIssuerPublic {
    /// parses one trusted serialized issuer public object.
    ///
    /// authentication and trust are intentionally not performed here. callers
    /// must authenticate the containing issuer definition before this public
    /// material becomes authoritative.
    pub fn from_json_slice(bytes: &[u8]) -> Result<Self, CryptoAdapterError> {
        let inner = serde_json::from_slice::<IssuerPublic<BbsScheme>>(bytes)
            .map_err(|_| CryptoAdapterError::IssuerPublicDeserializationFailed)?;

        Ok(Self { inner })
    }

    /// serializes the public snapshot using the backend serde json form.
    ///
    /// this is public material and is later embedded in the authenticated
    /// issuer credential definition. it is not issuer secret state.
    pub fn to_json_vec(&self) -> Result<Vec<u8>, CryptoAdapterError> {
        serde_json::to_vec(&self.inner)
            .map_err(|_| CryptoAdapterError::IssuerPublicSerializationFailed)
    }

    /// returns the backend generated issuer identifier for diagnostics.
    pub fn issuer_id(&self) -> &str {
        &self.inner.id
    }

    /// allows other modules inside this crate to use the pinned backend object.
    pub(crate) fn as_backend(&self) -> &IssuerPublic<BbsScheme> {
        &self.inner
    }

    /// test code can wrap an issuer created directly by the backend.
    ///
    /// production creation will later go through the explicit bootstrap path.
    #[cfg(test)]
    pub(crate) fn from_backend(inner: IssuerPublic<BbsScheme>) -> Self {
        Self { inner }
    }
}
