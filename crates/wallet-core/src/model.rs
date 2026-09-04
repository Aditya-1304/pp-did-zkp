use crypto_adapter::BbsCredential;

use domain_model::{CredentialProfileId, CredentialProfileVersion, Did, IssuerDefinitionDigest};

use serde::Serialize;

use crate::WalletError;

pub const VAULT_VERSION: &str = "PPDIDZKP-WALLET-VAULT-V1";

pub const DATABASE_SCHEMA_VERSION: i64 = 1;

pub const RECORD_VERSION: i64 = 1;

pub const DEFAULT_IDLE_AUTO_LOCK_SECONDS: u64 = 600;

pub(crate) const RECORD_AAD_PREFIX: &str = "PPDIDZKP-WALLET-RECORD-V1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RecordType {
    KeyCheck,
    HolderLinkSecret,
    EducationCredential,
    EmploymentCredential,
}

impl RecordType {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::KeyCheck => "KEY_CHECK",

            Self::HolderLinkSecret => "HOLDER_LINK_SECRET",

            Self::EducationCredential => "EDUCATION_CREDENTIAL",

            Self::EmploymentCredential => "EMPLOYMENT_CREDENTIAL",
        }
    }

    pub(crate) fn from_db(value: &str) -> Result<Self, WalletError> {
        match value {
            "KEY_CHECK" => Ok(Self::KeyCheck),

            "HOLDER_LINK_SECRET" => Ok(Self::HolderLinkSecret),

            "EDUCATION_CREDENTIAL" => Ok(Self::EducationCredential),

            "EMPLOYMENT_CREDENTIAL" => Ok(Self::EmploymentCredential),

            _ => Err(WalletError::UnsupportedRecordType {
                found: value.to_owned(),
            }),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CredentialSummary {
    pub record_id: String,

    pub issuer_did: Did,

    pub credential_profile: CredentialProfileId,

    pub credential_profile_version: CredentialProfileVersion,

    pub issuer_definition_digest: IssuerDefinitionDigest,
}

#[derive(Debug)]
pub struct StoredCredential {
    pub record_id: String,

    pub issuer_did: Did,

    pub credential_profile: CredentialProfileId,

    pub credential_profile_version: CredentialProfileVersion,

    pub issuer_definition_digest: IssuerDefinitionDigest,

    pub credential: BbsCredential,
}

#[derive(Clone)]
pub(crate) struct VaultMetadata {
    pub kdf_salt: [u8; crate::kdf::KDF_SALT_BYTES],

    pub kdf_memory_kib: u32,

    pub kdf_iterations: u32,

    pub kdf_parallelism: u32,
}
