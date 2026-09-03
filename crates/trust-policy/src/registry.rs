//! verifier-local contextual issuer trust
//!
//! did authentication and cryptographic credential validity are deliberately
//! not enough to establish institutional trust. the verifier explicitly accepts
//! credential-definition digests for individual credential profiles.

use std::collections::BTreeMap;

use domain_model::{
    CredentialProfileId, CredentialProfileVersion, Did, IssuerCredentialDefinitionV1,
    IssuerDefinitionDigest, VerificationMethodId,
};

use serde::{Deserialize, Serialize};

use thiserror::Error;

/// administrative state of one locally configured issuer definition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TrustStatus {
    Active,
    Suspended,
    Revoked,
}

/// one contextual verifier trust entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedIssuerDefinition {
    pub issuer_did: Did,
    pub credential_profile: CredentialProfileId,
    pub credential_profile_version: CredentialProfileVersion,
    pub issuer_definition_digest: IssuerDefinitionDigest,
    pub verification_method_id: VerificationMethodId,
    pub trust_status: TrustStatus,
    pub trust_valid_from: i64,
    pub trust_valid_until: Option<i64>,
}

/// result of evaluating an already authenticated definition against local trust.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrustDecision {
    Trusted,
    NotConfigured,
    IssuerDidMismatch,
    ProfileVersionMismatch,
    VerificationMethodMismatch,
    Suspended,
    Revoked,
    NotYetValid,
    Expired,
}

impl TrustDecision {
    pub const fn is_trusted(self) -> bool {
        matches!(self, Self::Trusted)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TrustRegistryError {
    #[error(
        "duplicate trust entry for credential profile {credential_profile} and definition digest {definition_digest}"
    )]
    DuplicateEntry {
        credential_profile: String,
        definition_digest: String,
    },

    #[error("invalid trust validity window for definition digest {definition_digest}")]
    InvalidTrustWindow { definition_digest: String },
}

type RegistryKey = (CredentialProfileId, IssuerDefinitionDigest);

/// bounded logical registry of verifier-approved issuer definitions.
///
/// persistence format is deliberately deferred until verifier persistence is
/// implemented. the trust semantics are already fixed and testable here.
#[derive(Clone, Debug, Default)]
pub struct TrustRegistry {
    entries: BTreeMap<RegistryKey, TrustedIssuerDefinition>,
}

impl TrustRegistry {
    pub fn new(
        entries: impl IntoIterator<Item = TrustedIssuerDefinition>,
    ) -> Result<Self, TrustRegistryError> {
        let mut registry = Self::default();

        for entry in entries {
            if entry
                .trust_valid_until
                .is_some_and(|until| until <= entry.trust_valid_from)
            {
                return Err(TrustRegistryError::InvalidTrustWindow {
                    definition_digest: entry.issuer_definition_digest.as_str().to_owned(),
                });
            }

            let key = (
                entry.credential_profile.clone(),
                entry.issuer_definition_digest.clone(),
            );

            if registry.entries.insert(key, entry.clone()).is_some() {
                return Err(TrustRegistryError::DuplicateEntry {
                    credential_profile: entry.credential_profile.as_str().to_owned(),

                    definition_digest: entry.issuer_definition_digest.as_str().to_owned(),
                });
            }
        }

        Ok(registry)
    }

    /// evaluates contextual trust for an already authenticated definition.
    ///
    /// digest is part of the lookup key. did resolution or a mathematically
    /// valid signature never automatically creates a trust entry.
    pub fn evaluate(
        &self,
        definition: &IssuerCredentialDefinitionV1,
        definition_digest: &IssuerDefinitionDigest,
        evaluation_time: i64,
    ) -> TrustDecision {
        let key = (
            definition.credential_profile.clone(),
            definition_digest.clone(),
        );

        let Some(entry) = self.entries.get(&key) else {
            return TrustDecision::NotConfigured;
        };

        if entry.issuer_did != definition.issuer_did {
            return TrustDecision::IssuerDidMismatch;
        }

        if entry.credential_profile_version != definition.credential_profile_version {
            return TrustDecision::ProfileVersionMismatch;
        }

        if entry.verification_method_id != definition.verification_method {
            return TrustDecision::VerificationMethodMismatch;
        }

        match entry.trust_status {
            TrustStatus::Active => {}

            TrustStatus::Suspended => {
                return TrustDecision::Suspended;
            }

            TrustStatus::Revoked => {
                return TrustDecision::Revoked;
            }
        }

        if evaluation_time < entry.trust_valid_from {
            return TrustDecision::NotYetValid;
        }

        if entry
            .trust_valid_until
            .is_some_and(|until| evaluation_time > until)
        {
            return TrustDecision::Expired;
        }

        TrustDecision::Trusted
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
