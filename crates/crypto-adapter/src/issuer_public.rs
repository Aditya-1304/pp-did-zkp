//! opaque wrapper around the pinned backend issuer public snapshot
//!
//! application crates never import `credx::IssuerPublic`. this adapter keeps
//! backend public material behind a project-owned type.

use credx::{issuer::IssuerPublic, knox::bbs::BbsScheme};

use serde_json::Value;

use crate::CryptoAdapterError;

#[derive(Clone, Debug)]
pub struct BbsIssuerPublic {
    pub(crate) inner: IssuerPublic<BbsScheme>,
}

impl BbsIssuerPublic {
    pub fn from_json_slice(bytes: &[u8]) -> Result<Self, CryptoAdapterError> {
        let inner = serde_json::from_slice::<IssuerPublic<BbsScheme>>(bytes)
            .map_err(|_| CryptoAdapterError::IssuerPublicDeserializationFailed)?;

        Ok(Self { inner })
    }

    pub fn from_json_value(value: &Value) -> Result<Self, CryptoAdapterError> {
        // credx's human-readable point/scalar deserializers require a borrowed
        // string. Reparse the transport value as JSON text so this public
        // boundary works for both HTTP DTOs and persisted JSON documents.
        let serialized = serde_json::to_string(value)
            .map_err(|_| CryptoAdapterError::IssuerPublicDeserializationFailed)?;

        let inner = serde_json::from_str::<IssuerPublic<BbsScheme>>(&serialized)
            .map_err(|_| CryptoAdapterError::IssuerPublicDeserializationFailed)?;

        Ok(Self { inner })
    }

    pub fn to_json_vec(&self) -> Result<Vec<u8>, CryptoAdapterError> {
        serde_json::to_vec(&self.inner)
            .map_err(|_| CryptoAdapterError::IssuerPublicSerializationFailed)
    }

    pub fn to_json_value(&self) -> Result<Value, CryptoAdapterError> {
        serde_json::to_value(&self.inner)
            .map_err(|_| CryptoAdapterError::IssuerPublicSerializationFailed)
    }

    pub fn issuer_id(&self) -> &str {
        &self.inner.id
    }

    pub(crate) fn as_backend(&self) -> &IssuerPublic<BbsScheme> {
        &self.inner
    }

    pub(crate) fn from_backend(inner: IssuerPublic<BbsScheme>) -> Self {
        Self { inner }
    }

    /// compares immutable issuer identity while intentionally ignoring the
    /// revocation accumulator which evolves as credentials are issued.
    pub(crate) fn static_identity_matches_backend(
        &self,
        other: &IssuerPublic<BbsScheme>,
    ) -> Result<bool, CryptoAdapterError> {
        let mut expected = serde_json::to_value(&self.inner)
            .map_err(|_| CryptoAdapterError::IssuerPublicSerializationFailed)?;

        let mut actual = serde_json::to_value(other)
            .map_err(|_| CryptoAdapterError::IssuerPublicSerializationFailed)?;

        remove_dynamic_revocation_state(&mut expected);

        remove_dynamic_revocation_state(&mut actual);

        Ok(expected == actual)
    }
}

fn remove_dynamic_revocation_state(value: &mut Value) {
    if let Some(object) = value.as_object_mut() {
        object.remove("revocation_registry");
    }
}
