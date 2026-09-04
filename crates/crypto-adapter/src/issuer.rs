//! production issuer bootstrap and restart serialization
//!
//! `Issuer::new` is confined to the explicit bootstrap functions in this file.
//! ordinary service startup restores the versioned json state instead.

use std::fmt;

use credx::{
    issuer::{Issuer, IssuerPublic},
    knox::bbs::BbsScheme,
};

use serde::{Deserialize, Serialize};

use crate::{
    BbsIssuerPublic, CryptoAdapterError,
    backend_schema::{
        education_credential_schema, education_issuer_schema_matches, employment_credential_schema,
        employment_issuer_schema_matches,
    },
};

pub const ISSUER_STATE_PLAINTEXT_VERSION: &str = "PPDIDZKP-ISSUER-STATE-V1";

pub struct BbsIssuerSecretState {
    pub(crate) inner: Issuer<BbsScheme>,
}

impl fmt::Debug for BbsIssuerSecretState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BbsIssuerSecretState")
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl BbsIssuerSecretState {
    pub fn to_versioned_json(&self) -> Result<Vec<u8>, CryptoAdapterError> {
        let plaintext = IssuerStatePlaintextRef {
            version: ISSUER_STATE_PLAINTEXT_VERSION,

            issuer: &self.inner,
        };

        serde_json::to_vec(&plaintext)
            .map_err(|_| CryptoAdapterError::IssuerStateSerializationFailed)
    }

    pub fn from_versioned_json(
        bytes: &[u8],
        frozen_public: &BbsIssuerPublic,
    ) -> Result<Self, CryptoAdapterError> {
        let plaintext = serde_json::from_slice::<IssuerStatePlaintextOwned>(bytes)
            .map_err(|_| CryptoAdapterError::IssuerStateDeserializationFailed)?;

        if plaintext.version != ISSUER_STATE_PLAINTEXT_VERSION {
            return Err(CryptoAdapterError::UnsupportedIssuerStateVersion {
                found: plaintext.version,
            });
        }

        let current_public: IssuerPublic<BbsScheme> = IssuerPublic::from(&plaintext.issuer);

        if !frozen_public.static_identity_matches_backend(&current_public)? {
            return Err(CryptoAdapterError::IssuerStatePublicMismatch);
        }

        Ok(Self {
            inner: plaintext.issuer,
        })
    }
}

pub fn bootstrap_education_issuer()
-> Result<(BbsIssuerPublic, BbsIssuerSecretState), CryptoAdapterError> {
    let schema = education_credential_schema()?;

    let (public, issuer) = Issuer::<BbsScheme>::new(&schema);

    if !education_issuer_schema_matches(&public)? {
        return Err(CryptoAdapterError::IssuerSchemaMismatch {
            slot: "education",

            profile: credential_profiles::education::PROFILE_ID,
        });
    }

    Ok((
        BbsIssuerPublic::from_backend(public),
        BbsIssuerSecretState { inner: issuer },
    ))
}

pub fn bootstrap_employment_issuer()
-> Result<(BbsIssuerPublic, BbsIssuerSecretState), CryptoAdapterError> {
    let schema = employment_credential_schema()?;

    let (public, issuer) = Issuer::<BbsScheme>::new(&schema);

    if !employment_issuer_schema_matches(&public)? {
        return Err(CryptoAdapterError::IssuerSchemaMismatch {
            slot: "employment",

            profile: credential_profiles::employment_income::PROFILE_ID,
        });
    }

    Ok((
        BbsIssuerPublic::from_backend(public),
        BbsIssuerSecretState { inner: issuer },
    ))
}

#[derive(Serialize)]
struct IssuerStatePlaintextRef<'a> {
    version: &'static str,

    issuer: &'a Issuer<BbsScheme>,
}

#[derive(Deserialize)]
struct IssuerStatePlaintextOwned {
    version: String,

    issuer: Issuer<BbsScheme>,
}
