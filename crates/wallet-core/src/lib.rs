//! encrypted rust wallet core
//!
//! sqlite is only the storage container. sensitive records are encrypted before
//! they cross the sqlite boundary and are decrypted only while the vault is
//! unlocked.

#![forbid(unsafe_code)]

mod credential_store;
mod errors;
mod issuance;
mod kdf;
mod model;
mod presentation;
mod record_crypto;
mod request_inspection;
mod vault;
mod verification_context;
mod wallet_identity;

use std::path::Path;

use crypto_adapter::{BbsCredential, HolderLinkSecret};

use did_resolver::DidDocument;

use domain_model::{
    Did, IssuerDefinitionDigest, IssuerDefinitionEnvelopeV1, PresentationEnvelopeV1,
    VerifierRequestEnvelopeV1,
};

pub use errors::WalletError;

pub use issuance::{CredentialIssuanceKind, PendingCredentialIssuance, PreparedCredentialIssuance};

pub use model::{
    CredentialSummary, DEFAULT_IDLE_AUTO_LOCK_SECONDS, StoredCredential, VAULT_VERSION,
};

pub use request_inspection::VerificationRequestInspection;

pub use kdf::{WalletKdfParameters, wallet_kdf_parameters};

pub(crate) use kdf::{
    KDF_ALGORITHM, KDF_ITERATIONS, KDF_MEMORY_KIB, KDF_OUTPUT_BYTES, KDF_PARALLELISM,
    KDF_SALT_BYTES, VaultKey, derive_vault_key, generate_salt, validate_kdf_metadata,
};

pub(crate) use model::{
    DATABASE_SCHEMA_VERSION, RECORD_AAD_PREFIX, RECORD_VERSION, RecordType, VaultMetadata,
};

pub(crate) use record_crypto::{decrypt_record, encrypt_record};

pub(crate) use vault::{DecryptedRecord, WalletVault};

pub struct WalletCore {
    vault: WalletVault,
}

impl WalletCore {
    /// creates a new vault and its permanent hidden holder binding.
    pub fn create(path: impl AsRef<Path>, password: &str) -> Result<Self, WalletError> {
        let path = path.as_ref().to_path_buf();

        let vault = WalletVault::create(&path, password)?;

        if let Err(error) = wallet_identity::initialize_holder_identity(&vault) {
            drop(vault);

            WalletVault::remove_files(&path);

            return Err(error);
        }

        Ok(Self { vault })
    }

    /// opens an existing vault in the locked state.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, WalletError> {
        Ok(Self {
            vault: WalletVault::open(path.as_ref())?,
        })
    }

    pub fn unlock(&mut self, password: &str) -> Result<(), WalletError> {
        self.vault.unlock(password)
    }

    pub fn lock(&mut self) {
        self.vault.lock();
    }

    pub fn is_unlocked(&self) -> bool {
        self.vault.is_unlocked()
    }

    /// Rust-only secret-bearing API.
    ///
    /// Tauri commands must never return this value to JavaScript.
    pub fn holder_link_secret(&self) -> Result<HolderLinkSecret, WalletError> {
        wallet_identity::load_holder_link_secret(&self.vault)
    }

    pub fn validate_issuance_material(
        &self,
        kind: CredentialIssuanceKind,
        did_document: &DidDocument,
        definition: &IssuerDefinitionEnvelopeV1,
        now: i64,
    ) -> Result<(), WalletError> {
        issuance::validate_issuer_material(kind, did_document, definition, now)
    }

    pub fn prepare_education_issuance(
        &self,
        did_document: &DidDocument,
        definition: &IssuerDefinitionEnvelopeV1,
        now: i64,
    ) -> Result<PreparedCredentialIssuance, WalletError> {
        issuance::prepare_issuance(
            self,
            CredentialIssuanceKind::Education,
            did_document,
            definition,
            now,
        )
    }

    pub fn prepare_employment_issuance(
        &self,
        did_document: &DidDocument,
        definition: &IssuerDefinitionEnvelopeV1,
        now: i64,
    ) -> Result<PreparedCredentialIssuance, WalletError> {
        issuance::prepare_issuance(
            self,
            CredentialIssuanceKind::Employment,
            did_document,
            definition,
            now,
        )
    }

    pub fn finalize_credential_issuance(
        &self,
        pending: PendingCredentialIssuance,
        response_profile: &str,
        response_definition_digest: &IssuerDefinitionDigest,
        blind_credential_bundle: &serde_json::Value,
    ) -> Result<String, WalletError> {
        issuance::finalize_issuance(
            self,
            pending,
            response_profile,
            response_definition_digest,
            blind_credential_bundle,
        )
    }

    pub fn store_education_credential(
        &self,
        issuer_did: Did,
        definition_digest: IssuerDefinitionDigest,
        credential: BbsCredential,
    ) -> Result<String, WalletError> {
        credential_store::store_education_credential(
            &self.vault,
            issuer_did,
            definition_digest,
            credential,
        )
    }

    pub fn store_employment_credential(
        &self,
        issuer_did: Did,
        definition_digest: IssuerDefinitionDigest,
        credential: BbsCredential,
    ) -> Result<String, WalletError> {
        credential_store::store_employment_credential(
            &self.vault,
            issuer_did,
            definition_digest,
            credential,
        )
    }

    /// Safe display metadata intended for the frontend.
    pub fn list_credential_summaries(&self) -> Result<Vec<CredentialSummary>, WalletError> {
        credential_store::credential_summaries(&self.vault)
    }

    /// Rust-only credential path used by local proof generation.
    pub fn load_credentials(&self) -> Result<Vec<StoredCredential>, WalletError> {
        credential_store::load_credentials(&self.vault)
    }

    /// Authenticates the complete request and issuer material before displaying
    /// a consent screen.
    #[allow(clippy::too_many_arguments)]
    pub fn inspect_verification_request(
        &self,
        request: &VerifierRequestEnvelopeV1,
        verifier_did: &DidDocument,
        education_did: &DidDocument,
        education_definition: &IssuerDefinitionEnvelopeV1,
        employment_did: &DidDocument,
        employment_definition: &IssuerDefinitionEnvelopeV1,
        now: i64,
    ) -> Result<VerificationRequestInspection, WalletError> {
        request_inspection::inspect(
            self,
            request,
            verifier_did,
            education_did,
            education_definition,
            employment_did,
            employment_definition,
            now,
        )
    }

    /// Creates the proof only after explicit user consent.
    ///
    /// The resulting presentation remains in Rust and should be sent directly
    /// to the verifier rather than returned to JavaScript.
    #[allow(clippy::too_many_arguments)]
    pub fn create_compound_presentation_after_consent(
        &self,
        request: &VerifierRequestEnvelopeV1,
        verifier_did: &DidDocument,
        education_did: &DidDocument,
        education_definition: &IssuerDefinitionEnvelopeV1,
        employment_did: &DidDocument,
        employment_definition: &IssuerDefinitionEnvelopeV1,
        now: i64,
    ) -> Result<PresentationEnvelopeV1, WalletError> {
        presentation::create_after_consent(
            self,
            request,
            verifier_did,
            education_did,
            education_definition,
            employment_did,
            employment_definition,
            now,
        )
    }
}
