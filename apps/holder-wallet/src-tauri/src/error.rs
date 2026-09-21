use serde::Serialize;

use wallet_core::WalletError;

#[derive(Clone, Debug, Serialize)]
pub(crate) struct CommandError {
    pub code: String,
    pub message: String,
}

impl CommandError {
    pub(crate) fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }

    pub(crate) fn internal() -> Self {
        Self::new(
            "INTERNAL_ERROR",
            "The wallet could not complete the operation.",
        )
    }

    pub(crate) fn network() -> Self {
        Self::new("NETWORK_ERROR", "The remote service could not be reached.")
    }

    pub(crate) fn remote(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(code, message)
    }

    pub(crate) fn from_wallet(error: WalletError) -> Self {
        match error {
            WalletError::VaultAlreadyExists => {
                Self::new("VAULT_ALREADY_EXISTS", "A holder wallet already exists.")
            }

            WalletError::VaultMissing => {
                Self::new("VAULT_MISSING", "The holder wallet does not exist.")
            }

            WalletError::EmptyPassword => {
                Self::new("EMPTY_PASSWORD", "Wallet password must not be empty.")
            }

            WalletError::WalletLocked => {
                Self::new("WALLET_LOCKED", "Unlock the wallet before continuing.")
            }

            WalletError::WalletAlreadyUnlocked => {
                Self::new("WALLET_ALREADY_UNLOCKED", "The wallet is already unlocked.")
            }

            WalletError::VaultAuthenticationFailed => Self::new(
                "VAULT_AUTHENTICATION_FAILED",
                "The wallet password is incorrect.",
            ),

            WalletError::RequestAuthenticationFailed => Self::new(
                "REQUEST_AUTHENTICATION_FAILED",
                "The verifier request could not be authenticated.",
            ),

            WalletError::RequestProfileDomainInvalid => Self::new(
                "REQUEST_PROFILE_DOMAIN_INVALID",
                "The verifier request contains values outside the supported credential ranges.",
            ),

            WalletError::IssuerDefinitionAuthenticationFailed => Self::new(
                "ISSUER_DEFINITION_INVALID",
                "An issuer credential definition could not be authenticated.",
            ),

            WalletError::IssuerDefinitionNotAccepted => Self::new(
                "ISSUER_DEFINITION_NOT_ACCEPTED",
                "The issuer definition is not accepted by this verification request.",
            ),

            WalletError::IssuanceProfileMismatch => Self::new(
                "ISSUANCE_PROFILE_MISMATCH",
                "The issuer definition does not match the requested credential profile.",
            ),

            WalletError::IssuerDefinitionChangedDuringIssuance => Self::new(
                "ISSUER_DEFINITION_CHANGED",
                "The issuer definition changed during issuance.",
            ),

            WalletError::BlindIssuanceResponseProfileMismatch => Self::new(
                "ISSUANCE_RESPONSE_PROFILE_MISMATCH",
                "The issuer returned a credential for the wrong profile.",
            ),

            WalletError::BlindCredentialFinalizationFailed => Self::new(
                "CREDENTIAL_FINALIZATION_FAILED",
                "The blind credential could not be finalized.",
            ),

            WalletError::MissingCredentialForRequest { .. } => Self::new(
                "MISSING_CREDENTIAL",
                "The wallet does not contain all credentials required by this request.",
            ),

            WalletError::AmbiguousCredentialForRequest { .. } => Self::new(
                "AMBIGUOUS_CREDENTIAL",
                "More than one wallet credential matches the request.",
            ),

            WalletError::PresentationCreationFailed => Self::new(
                "PRESENTATION_CREATION_FAILED",
                "The local zero-knowledge presentation could not be created.",
            ),

            WalletError::RecordAuthenticationFailed
            | WalletError::RecordStructureInvalid
            | WalletError::InvalidVaultSchema
            | WalletError::UnsupportedVaultVersion { .. }
            | WalletError::UnsupportedKdfProfile
            | WalletError::UnsupportedRecordType { .. }
            | WalletError::UnsupportedRecordVersion { .. }
            | WalletError::UnsupportedCredentialPayloadVersion { .. }
            | WalletError::CredentialProfileMismatch
            | WalletError::InvalidIssuerDefinitionDigest
            | WalletError::InvalidHolderLinkSecret => Self::new(
                "WALLET_DATA_INVALID",
                "Encrypted wallet data could not be authenticated or validated.",
            ),

            _ => Self::internal(),
        }
    }
}
