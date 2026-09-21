use std::{net::SocketAddr, path::PathBuf};

use domain_model::{Audience, Did, VerificationMethodId};

use serde::{Deserialize, Serialize};

pub const VERIFIER_SERVICE_CONFIG_VERSION: &str = "PPDIDZKP-VERIFIER-SERVICE-V1";
pub const VERIFIER_SERVICE_ID: &str = "verifier-service";

/// Prototype freshness ceiling for authenticated B7 accumulator state.
/// A production deployment must choose this value from its issuer publication SLA.
pub const MAX_REVOCATION_STATE_AGE_SECONDS: i64 = 86_400;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistedVerifierConfigV1 {
    pub version: String,
    pub service_id: String,
    pub verifier_did: Did,
    pub audience: Audience,
    pub verification_method_id: VerificationMethodId,
}

#[derive(Clone, Debug)]
pub struct VerifierBootstrapConfig {
    pub state_dir: PathBuf,
    pub master_secret_file: PathBuf,
    pub verifier_did: String,
    pub audience: String,
    pub education_did_file: PathBuf,
    pub education_definition_file: PathBuf,
    pub employment_did_file: PathBuf,
    pub employment_definition_file: PathBuf,
}

#[derive(Clone, Debug)]
pub struct VerifierServeConfig {
    pub state_dir: PathBuf,
    pub master_secret_file: PathBuf,
    pub listen: SocketAddr,
}

#[derive(Clone, Debug, Serialize)]
pub struct VerifierBootstrapSummary {
    pub verifier_did: String,
    pub education_definition_digest: String,
    pub employment_definition_digest: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct VerifierHealthResponseV1 {
    pub status: &'static str,
    pub service: &'static str,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateVerificationRequestV1 {
    pub minimum_annual_income_inr: Option<i64>,
}
