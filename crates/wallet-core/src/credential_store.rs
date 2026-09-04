use credential_profiles::{education, employment_income};

use crypto_adapter::BbsCredential;

use domain_model::{CredentialProfileId, CredentialProfileVersion, Did, IssuerDefinitionDigest};

use serde::{Deserialize, Serialize};

use serde_json::Value;

use zeroize::Zeroizing;

use crate::{
    CredentialSummary, DecryptedRecord, RecordType, StoredCredential, WalletError, WalletVault,
};

const STORED_CREDENTIAL_VERSION: &str = "PPDIDZKP-WALLET-CREDENTIAL-V1";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredCredentialPayloadV1 {
    version: String,

    issuer_did: Did,

    credential_profile: CredentialProfileId,

    credential_profile_version: CredentialProfileVersion,

    issuer_definition_digest: IssuerDefinitionDigest,

    credential: Value,
}

pub(crate) fn store_education_credential(
    vault: &WalletVault,
    issuer_did: Did,
    definition_digest: IssuerDefinitionDigest,
    credential: BbsCredential,
) -> Result<String, WalletError> {
    store_credential(
        vault,
        RecordType::EducationCredential,
        education::PROFILE_ID,
        education::PROFILE_VERSION,
        issuer_did,
        definition_digest,
        credential,
    )
}

pub(crate) fn store_employment_credential(
    vault: &WalletVault,
    issuer_did: Did,
    definition_digest: IssuerDefinitionDigest,
    credential: BbsCredential,
) -> Result<String, WalletError> {
    store_credential(
        vault,
        RecordType::EmploymentCredential,
        employment_income::PROFILE_ID,
        employment_income::PROFILE_VERSION,
        issuer_did,
        definition_digest,
        credential,
    )
}

fn store_credential(
    vault: &WalletVault,
    record_type: RecordType,
    profile_id: &'static str,
    profile_version: u32,
    issuer_did: Did,
    definition_digest: IssuerDefinitionDigest,
    credential: BbsCredential,
) -> Result<String, WalletError> {
    validate_definition_digest(&definition_digest)?;

    let credential = credential
        .to_json_value()
        .map_err(|_| WalletError::CryptoAdapterFailure)?;

    let payload = StoredCredentialPayloadV1 {
        version: STORED_CREDENTIAL_VERSION.to_owned(),

        issuer_did,

        credential_profile: CredentialProfileId::new(profile_id)
            .map_err(|_| WalletError::RecordStructureInvalid)?,

        credential_profile_version: CredentialProfileVersion::new(profile_version),

        issuer_definition_digest: definition_digest,

        credential,
    };

    let plaintext = Zeroizing::new(
        serde_json::to_vec(&payload).map_err(|_| WalletError::RecordSerializationFailed)?,
    );

    vault.insert_record(record_type, plaintext.as_slice())
}

pub(crate) fn credential_summaries(
    vault: &WalletVault,
) -> Result<Vec<CredentialSummary>, WalletError> {
    vault
        .application_records()?
        .into_iter()
        .map(|record| {
            let record_id = record.record_id.clone();

            let payload = parse_payload(&record)?;

            Ok(CredentialSummary {
                record_id,

                issuer_did: payload.issuer_did,

                credential_profile: payload.credential_profile,

                credential_profile_version: payload.credential_profile_version,

                issuer_definition_digest: payload.issuer_definition_digest,
            })
        })
        .collect()
}

pub(crate) fn load_credentials(vault: &WalletVault) -> Result<Vec<StoredCredential>, WalletError> {
    vault
        .application_records()?
        .into_iter()
        .map(|record| {
            let record_id = record.record_id.clone();

            let payload = parse_payload(&record)?;

            let credential = BbsCredential::from_json_value(&payload.credential)
                .map_err(|_| WalletError::CryptoAdapterFailure)?;

            Ok(StoredCredential {
                record_id,

                issuer_did: payload.issuer_did,

                credential_profile: payload.credential_profile,

                credential_profile_version: payload.credential_profile_version,

                issuer_definition_digest: payload.issuer_definition_digest,

                credential,
            })
        })
        .collect()
}

fn parse_payload(record: &DecryptedRecord) -> Result<StoredCredentialPayloadV1, WalletError> {
    let payload = serde_json::from_slice::<StoredCredentialPayloadV1>(record.plaintext.as_slice())
        .map_err(|_| WalletError::RecordSerializationFailed)?;

    if payload.version != STORED_CREDENTIAL_VERSION {
        return Err(WalletError::UnsupportedCredentialPayloadVersion {
            found: payload.version,
        });
    }

    match record.record_type {
        RecordType::EducationCredential => {
            if payload.credential_profile.as_str() != education::PROFILE_ID
                || payload.credential_profile_version.get() != education::PROFILE_VERSION
            {
                return Err(WalletError::CredentialProfileMismatch);
            }
        }

        RecordType::EmploymentCredential => {
            if payload.credential_profile.as_str() != employment_income::PROFILE_ID
                || payload.credential_profile_version.get() != employment_income::PROFILE_VERSION
            {
                return Err(WalletError::CredentialProfileMismatch);
            }
        }

        _ => {
            return Err(WalletError::CredentialProfileMismatch);
        }
    }

    validate_definition_digest(&payload.issuer_definition_digest)?;

    Ok(payload)
}

fn validate_definition_digest(digest: &IssuerDefinitionDigest) -> Result<(), WalletError> {
    protocol::decode_issuer_definition_digest(digest, "wallet.issuer_definition_digest")
        .map(|_| ())
        .map_err(|_| WalletError::InvalidIssuerDefinitionDigest)
}
