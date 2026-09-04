use std::io;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum WalletError {
    #[error("wallet vault already exists")]
    VaultAlreadyExists,

    #[error("wallet vault does not exist")]
    VaultMissing,

    #[error("wallet database schema is invalid")]
    InvalidVaultSchema,

    #[error("unsupported wallet vault version: {found}")]
    UnsupportedVaultVersion { found: String },

    #[error("wallet uses an unsupported kdf profile")]
    UnsupportedKdfProfile,

    #[error("wallet password must not be empty")]
    EmptyPassword,

    #[error("argon2id key derivation failed")]
    KeyDerivationFailed,

    #[error("wallet is locked")]
    WalletLocked,

    #[error("wallet is already unlocked")]
    WalletAlreadyUnlocked,

    #[error("wallet password or key-check authentication failed")]
    VaultAuthenticationFailed,

    #[error("record encryption failed")]
    RecordEncryptionFailed,

    #[error("encrypted record authentication failed")]
    RecordAuthenticationFailed,

    #[error("encrypted record structure is invalid")]
    RecordStructureInvalid,

    #[error("unsupported encrypted record type: {found}")]
    UnsupportedRecordType { found: String },

    #[error("unsupported encrypted record version: {found}")]
    UnsupportedRecordVersion { found: i64 },

    #[error("missing singleton wallet record: {record_type}")]
    MissingSingletonRecord { record_type: &'static str },

    #[error("duplicate singleton wallet record: {record_type}")]
    DuplicateSingletonRecord { record_type: &'static str },

    #[error("wallet record serialization failed")]
    RecordSerializationFailed,

    #[error("wallet credential payload has an unsupported version: {found}")]
    UnsupportedCredentialPayloadVersion { found: String },

    #[error("credential record profile does not match its encrypted record type")]
    CredentialProfileMismatch,

    #[error("stored issuer definition digest is invalid")]
    InvalidIssuerDefinitionDigest,

    #[error("holder link secret could not be restored")]
    InvalidHolderLinkSecret,

    #[error("crypto adapter rejected stored credential material")]
    CryptoAdapterFailure,

    #[error("wallet database operation failed")]
    Database(#[from] rusqlite::Error),

    #[error("wallet filesystem operation failed")]
    Io(#[from] io::Error),
}
