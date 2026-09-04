use std::{path::PathBuf, str::FromStr};

use domain_model::{
    CredentialProfileId, CredentialProfileVersion, Did, IssuerDefinitionDigest,
    VerificationMethodId,
};

use serde::{Deserialize, Serialize};

use serde_json::Value;

pub const SERVICE_CONFIG_VERSION: &str = "PPDIDZKP-ISSUER-SERVICE-V1";

pub const ISSUANCE_SESSION_VERSION: &str = "PPDIDZKP-ISSUANCE-SESSION-V1";

pub const BLIND_ISSUANCE_VERSION: &str = "PPDIDZKP-BLIND-ISSUANCE-V1";

pub const ISSUANCE_SESSION_LIFETIME_SECONDS: i64 = 300;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IssuerServiceRole {
    University,
    Employer,
}

impl IssuerServiceRole {
    pub const fn service_id(self) -> &'static str {
        match self {
            Self::University => "university-issuer",

            Self::Employer => "employer-issuer",
        }
    }

    pub const fn profile_id(self) -> &'static str {
        match self {
            Self::University => credential_profiles::education::PROFILE_ID,

            Self::Employer => credential_profiles::employment_income::PROFILE_ID,
        }
    }

    pub const fn profile_version(self) -> u32 {
        match self {
            Self::University => credential_profiles::education::PROFILE_VERSION,

            Self::Employer => credential_profiles::employment_income::PROFILE_VERSION,
        }
    }
}

impl FromStr for IssuerServiceRole {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "university" => Ok(Self::University),

            "employer" => Ok(Self::Employer),

            _ => Err("unknown issuer service role"),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistedIssuerServiceConfigV1 {
    pub version: String,

    pub service_id: String,

    pub role: IssuerServiceRole,

    pub issuer_did: Did,

    pub credential_profile: CredentialProfileId,

    pub credential_profile_version: CredentialProfileVersion,

    pub verification_method_id: VerificationMethodId,
}

#[derive(Clone, Debug)]
pub struct BootstrapConfig {
    pub role: IssuerServiceRole,

    pub issuer_did: String,

    pub state_dir: PathBuf,

    pub master_secret_file: PathBuf,

    pub definition_valid_from: i64,

    pub definition_valid_until: i64,
}

#[derive(Clone, Debug)]
pub struct ServeConfig {
    pub expected_role: IssuerServiceRole,

    pub state_dir: PathBuf,

    pub master_secret_file: PathBuf,

    pub subjects_file: PathBuf,

    pub listen: std::net::SocketAddr,
}

#[derive(Clone, Debug, Serialize)]
pub struct BootstrapSummary {
    pub role: IssuerServiceRole,

    pub issuer_did: String,

    pub credential_profile: String,

    pub issuer_definition_digest: String,

    pub backend_issuer_id: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct HealthResponseV1 {
    pub status: &'static str,

    pub service: String,

    pub credential_profile: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuanceSessionRequestV1 {
    pub version: String,

    pub local_subject_ref: String,

    pub demo_auth_code: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuanceSessionResponseV1 {
    pub version: String,

    pub issuance_session_id: String,

    pub expires_at: i64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BlindIssueRequestV1 {
    pub version: String,

    pub issuance_session_id: String,

    pub blind_request: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlindIssueResponseV1 {
    pub version: String,

    pub credential_profile: String,

    pub issuer_definition_digest: IssuerDefinitionDigest,

    pub blind_credential_bundle: Value,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn holder_cannot_submit_authoritative_income_through_blind_issue_body() {
        let value = serde_json::json!({
            "version":
                BLIND_ISSUANCE_VERSION,

            "issuance_session_id":
                "session-1",

            "blind_request":
                {},

            "annual_income_inr":
                9_999_999_999_i64
        });

        assert!(serde_json::from_value::<BlindIssueRequestV1>(value,).is_err());
    }

    #[test]
    fn holder_cannot_submit_authoritative_degree_through_blind_issue_body() {
        let value = serde_json::json!({
            "version":
                BLIND_ISSUANCE_VERSION,

            "issuance_session_id":
                "session-1",

            "blind_request":
                {},

            "degree_name":
                "fake degree"
        });

        assert!(serde_json::from_value::<BlindIssueRequestV1>(value,).is_err());
    }
}
