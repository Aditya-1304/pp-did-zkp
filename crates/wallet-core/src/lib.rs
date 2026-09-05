//! encrypted rust wallet core
//!
//! sqlite is only the storage container. sensitive records are encrypted before
//! they cross the sqlite boundary and are decrypted only while the vault is
//! unlocked.

#![forbid(unsafe_code)]

mod credential_store;
mod errors;
mod kdf;
mod model;
mod presentation;
mod record_crypto;
mod vault;
mod wallet_identity;

use std::path::Path;

use crypto_adapter::{BbsCredential, HolderLinkSecret};

use did_resolver::DidDocument;

use domain_model::{
    Did, IssuerDefinitionDigest, IssuerDefinitionEnvelopeV1, PresentationEnvelopeV1,
    VerifierRequestEnvelopeV1,
};

pub use errors::WalletError;

pub use model::{
    CredentialSummary, DEFAULT_IDLE_AUTO_LOCK_SECONDS, StoredCredential, VAULT_VERSION,
};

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
    /// creates a new vault and its one permanent holder-binding identity.
    ///
    /// the returned vault is unlocked because the user has just supplied the
    /// password during creation. reopening the database later always starts
    /// locked.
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

    /// this remains a rust-only secret-bearing API. milestone-6 tauri commands
    /// must never return this value to javascript.
    pub fn holder_link_secret(&self) -> Result<HolderLinkSecret, WalletError> {
        wallet_identity::load_holder_link_secret(&self.vault)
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

    /// safe metadata boundary intended for the future frontend.
    pub fn list_credential_summaries(&self) -> Result<Vec<CredentialSummary>, WalletError> {
        credential_store::credential_summaries(&self.vault)
    }

    /// rust-only path used later by local proof generation.
    pub fn load_credentials(&self) -> Result<Vec<StoredCredential>, WalletError> {
        credential_store::load_credentials(&self.vault)
    }

    /// Creates the proof only after the caller has obtained explicit user
    /// consent. Milestone 6 will place the consent screen immediately before
    /// this Rust-only call.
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
