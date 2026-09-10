//! Wallet-owned blind issuance lifecycle.
//!
//! The Tauri application may carry the opaque pending object between commands,
//! but it never receives the holder link secret or backend credential objects.

use credential_profiles::{education, employment_income};

use crypto_adapter::{
    BbsIssuerPublic, BlindRequestContinuation, finalize_blind_credential,
    prepare_education_blind_request, prepare_employment_blind_request,
};

use did_resolver::DidDocument;

use domain_model::{Did, IssuerDefinitionDigest, IssuerDefinitionEnvelopeV1};

use issuer_definition::authenticate_issuer_definition;

use serde_json::Value;

use crate::{WalletCore, WalletError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialIssuanceKind {
    Education,
    Employment,
}

impl CredentialIssuanceKind {
    pub const fn profile_id(self) -> &'static str {
        match self {
            Self::Education => education::PROFILE_ID,
            Self::Employment => employment_income::PROFILE_ID,
        }
    }

    pub const fn profile_version(self) -> u32 {
        match self {
            Self::Education => education::PROFILE_VERSION,
            Self::Employment => employment_income::PROFILE_VERSION,
        }
    }
}

/// Opaque Rust-only continuation for a blind issuance transaction.
///
/// The continuation contains secret-bearing backend state and must never be
/// serialized or returned through a Tauri command.
pub struct PendingCredentialIssuance {
    kind: CredentialIssuanceKind,
    issuer_did: Did,
    issuer_definition_digest: IssuerDefinitionDigest,
    continuation: BlindRequestContinuation,
}

/// Result of preparing blind issuance.
///
/// Only `blind_request` is transportable. `pending` remains inside Rust.
pub struct PreparedCredentialIssuance {
    blind_request: Value,
    pending: PendingCredentialIssuance,
}

impl PreparedCredentialIssuance {
    pub fn into_parts(self) -> (Value, PendingCredentialIssuance) {
        (self.blind_request, self.pending)
    }
}

pub(crate) fn validate_issuer_material(
    kind: CredentialIssuanceKind,
    did_document: &DidDocument,
    definition: &IssuerDefinitionEnvelopeV1,
    now: i64,
) -> Result<(), WalletError> {
    authenticate_issuer_definition(definition, did_document, now)
        .map_err(|_| WalletError::IssuerDefinitionAuthenticationFailed)?;

    if definition.definition.credential_profile.as_str() != kind.profile_id()
        || definition.definition.credential_profile_version.get() != kind.profile_version()
    {
        return Err(WalletError::IssuanceProfileMismatch);
    }

    BbsIssuerPublic::from_json_value(&definition.definition.issuer_public)
        .map_err(|_| WalletError::CryptoAdapterFailure)?;

    Ok(())
}

pub(crate) fn prepare_issuance(
    wallet: &WalletCore,
    kind: CredentialIssuanceKind,
    did_document: &DidDocument,
    definition: &IssuerDefinitionEnvelopeV1,
    now: i64,
) -> Result<PreparedCredentialIssuance, WalletError> {
    validate_issuer_material(kind, did_document, definition, now)?;

    let public = BbsIssuerPublic::from_json_value(&definition.definition.issuer_public)
        .map_err(|_| WalletError::CryptoAdapterFailure)?;

    let holder_link_secret = wallet.holder_link_secret()?;

    let prepared = match kind {
        CredentialIssuanceKind::Education => {
            prepare_education_blind_request(&public, &holder_link_secret)
        }

        CredentialIssuanceKind::Employment => {
            prepare_employment_blind_request(&public, &holder_link_secret)
        }
    }
    .map_err(|_| WalletError::CryptoAdapterFailure)?;

    let (blind_request, continuation) = prepared.into_parts();

    Ok(PreparedCredentialIssuance {
        blind_request,

        pending: PendingCredentialIssuance {
            kind,
            issuer_did: definition.definition.issuer_did.clone(),
            issuer_definition_digest: definition.definition_digest.clone(),
            continuation,
        },
    })
}

pub(crate) fn finalize_issuance(
    wallet: &WalletCore,
    pending: PendingCredentialIssuance,
    response_profile: &str,
    response_definition_digest: &IssuerDefinitionDigest,
    blind_credential_bundle: &Value,
) -> Result<String, WalletError> {
    if response_profile != pending.kind.profile_id() {
        return Err(WalletError::BlindIssuanceResponseProfileMismatch);
    }

    if response_definition_digest != &pending.issuer_definition_digest {
        return Err(WalletError::IssuerDefinitionChangedDuringIssuance);
    }

    let credential = finalize_blind_credential(blind_credential_bundle, pending.continuation)
        .map_err(|_| WalletError::BlindCredentialFinalizationFailed)?;

    match pending.kind {
        CredentialIssuanceKind::Education => wallet.store_education_credential(
            pending.issuer_did,
            pending.issuer_definition_digest,
            credential,
        ),

        CredentialIssuanceKind::Employment => wallet.store_employment_credential(
            pending.issuer_did,
            pending.issuer_definition_digest,
            credential,
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        time::{SystemTime, UNIX_EPOCH},
    };

    use credential_profiles::education::EducationCredentialData;

    use crypto_adapter::{BbsIssuerPublic, blind_issue_education, bootstrap_education_issuer};

    use did_resolver::{DidDocument, VerificationMethod, VerificationRelationshipEntry};

    use domain_model::{
        CredentialProfileId, CredentialProfileVersion, Did, IssuerCredentialDefinitionV1,
        IssuerDefinitionDigest, IssuerDefinitionVersion, ProofProfileId, VerificationMethodId,
    };

    use issuer_definition::{Ed25519SigningKey, sign_issuer_definition};

    use uuid::Uuid;

    use super::*;

    #[test]
    fn finalization_rejects_definition_substitution_before_storage() {
        // realistic bug:
        // an issuance starts under definition A but the HTTP response claims
        // that the credential belongs to another definition B.
        let root = std::env::temp_dir().join(format!("ppdidzkp-m6-issuance-{}", Uuid::new_v4()));

        fs::create_dir_all(&root).unwrap();

        let wallet_path = root.join("wallet.db");

        let wallet = WalletCore::create(&wallet_path, "milestone-six-test-password").unwrap();

        let now = unix_seconds();

        let verification_day = now.div_euclid(86_400);

        let (public, mut issuer) = bootstrap_education_issuer().unwrap();

        let (did_document, definition) = education_material(&public, now);

        let prepared = prepare_issuance(
            &wallet,
            CredentialIssuanceKind::Education,
            &did_document,
            &definition,
            now,
        )
        .unwrap();

        let (blind_request, pending) = prepared.into_parts();

        let blind_bundle = blind_issue_education(
            &mut issuer,
            &blind_request,
            "m6-revocation-id",
            &EducationCredentialData {
                isced_level: 6,
                degree_name: "B.Tech".to_owned(),
                field_of_study: "Computer Engineering".to_owned(),
                graduation_day: verification_day - 400,
                valid_from_day: verification_day - 30,
                valid_until_day: verification_day + 365,
            },
        )
        .unwrap();

        let wrong_digest =
            IssuerDefinitionDigest::new(protocol::encode_base64url_no_pad(&[7_u8; 32])).unwrap();

        let result = finalize_issuance(
            &wallet,
            pending,
            education::PROFILE_ID,
            &wrong_digest,
            &blind_bundle,
        );

        assert!(matches!(
            result,
            Err(WalletError::IssuerDefinitionChangedDuringIssuance)
        ));

        assert!(wallet.list_credential_summaries().unwrap().is_empty());

        drop(wallet);

        let _ = fs::remove_dir_all(root);
    }

    fn education_material(
        public: &BbsIssuerPublic,
        now: i64,
    ) -> (DidDocument, IssuerDefinitionEnvelopeV1) {
        let signing_key = Ed25519SigningKey::generate();

        let issuer_did = Did::new("did:web:university.example").unwrap();

        let verification_method =
            VerificationMethodId::new("did:web:university.example#credential-definition-key")
                .unwrap();

        let did_document = DidDocument {
            id: issuer_did.clone(),

            verification_method: vec![VerificationMethod {
                id: verification_method.clone(),
                method_type: "JsonWebKey2020".to_owned(),
                controller: issuer_did.clone(),
                public_key_jwk: signing_key.public_key().to_jwk(),
            }],

            authentication: vec![],

            assertion_method: vec![VerificationRelationshipEntry::Reference(
                verification_method.as_str().to_owned(),
            )],
        };

        let definition = IssuerCredentialDefinitionV1 {
            version: IssuerDefinitionVersion::new(protocol::constants::ISSUER_DEFINITION_VERSION)
                .unwrap(),

            issuer_did,

            credential_profile: CredentialProfileId::new(education::PROFILE_ID).unwrap(),

            credential_profile_version: CredentialProfileVersion::new(education::PROFILE_VERSION),

            proof_suite: ProofProfileId::new(protocol::constants::PROOF_PROFILE).unwrap(),

            credx_revision: protocol::constants::CREDX_GIT_REVISION.to_owned(),

            issuer_public: public.to_json_value().unwrap(),

            valid_from: now - 3_600,

            valid_until: now + 86_400,

            verification_method,
        };

        (
            did_document,
            sign_issuer_definition(definition, &signing_key).unwrap(),
        )
    }

    fn unix_seconds() -> i64 {
        i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap()
    }
}
