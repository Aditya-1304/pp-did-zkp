use std::{
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use credential_profiles::{
    education::{self, EducationCredentialData},
    employment_income::{self, EmploymentIncomeCredentialData},
};

use crypto_adapter::{
    BbsCredential, BbsIssuerPublic, BenchmarkProofScenario, HolderLinkSecret,
    blind_issue_education, blind_issue_employment, bootstrap_education_issuer,
    bootstrap_employment_issuer, create_benchmark_presentation, create_full_disclosure_baseline,
    finalize_blind_credential, prepare_education_blind_request, prepare_employment_blind_request,
    verify_benchmark_presentation, verify_full_disclosure_baseline,
};

use domain_model::{
    Audience, CredentialProfileId, Did, EducationPolicyV1, EmploymentPolicyV1,
    IssuerDefinitionDigest, PolicyId, PolicyVersion, ProofProfileId, RequestId, RequestNonce,
    RequestVersion, VerificationPolicyV1, VerificationRequestV1, VerifierContextV1,
};

use sha2::{Digest, Sha256};

use crate::BenchmarkError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BenchmarkScenario {
    B0,
    B1,
    B2,
    B3,
    B4,
    B5,
    B6,
}

impl BenchmarkScenario {
    pub const ALL: [Self; 7] = [
        Self::B0,
        Self::B1,
        Self::B2,
        Self::B3,
        Self::B4,
        Self::B5,
        Self::B6,
    ];

    pub const fn id(self) -> &'static str {
        match self {
            Self::B0 => "B0",
            Self::B1 => "B1",
            Self::B2 => "B2",
            Self::B3 => "B3",
            Self::B4 => "B4",
            Self::B5 => "B5",
            Self::B6 => "B6",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::B0 => "full disclosure",

            Self::B1 => "education proof only",

            Self::B2 => "employment proof only",

            Self::B3 => "two independent proofs",

            Self::B4 => "compound without equality",

            Self::B5 => "final compound",

            Self::B6 => "final compound with disclosed degree",
        }
    }

    pub const fn disclosed_count(self) -> usize {
        match self {
            Self::B0 => education::CLAIM_COUNT + employment_income::CLAIM_COUNT,

            Self::B6 => 1,

            _ => 0,
        }
    }

    pub fn disclosed_names(self) -> String {
        match self {
            Self::B0 => {
                let mut names = education::CLAIM_LABELS
                    .iter()
                    .map(|value| format!("education.{value}"))
                    .collect::<Vec<_>>();

                names.extend(
                    employment_income::CLAIM_LABELS
                        .iter()
                        .map(|value| format!("employment.{value}")),
                );

                names.join("|")
            }

            Self::B6 => "education.degree_name".to_owned(),

            _ => String::new(),
        }
    }
}

pub struct CryptoFixture {
    pub education_public: BbsIssuerPublic,

    pub employment_public: BbsIssuerPublic,

    pub education: BbsCredential,

    pub employment: BbsCredential,
}

pub enum ScenarioArtifact {
    FullDisclosure(Vec<u8>),

    SingleProof(String),

    IndependentProofs {
        education: String,

        employment: String,
    },
}

impl ScenarioArtifact {
    pub fn wire_bytes(&self) -> usize {
        match self {
            Self::FullDisclosure(bytes) => bytes.len(),

            Self::SingleProof(encoded) => encoded.len(),

            Self::IndependentProofs {
                education,
                employment,
            } => education.len() + employment.len(),
        }
    }

    pub fn serialized_payload_bytes(&self) -> Result<usize, BenchmarkError> {
        match self {
            Self::FullDisclosure(bytes) => Ok(bytes.len()),

            Self::SingleProof(encoded) => {
                Ok(protocol::decode_base64url_no_pad("benchmark.presentation", encoded)?.len())
            }

            Self::IndependentProofs {
                education,
                employment,
            } => Ok(
                protocol::decode_base64url_no_pad("benchmark.presentation", education)?.len()
                    + protocol::decode_base64url_no_pad("benchmark.presentation", employment)?
                        .len(),
            ),
        }
    }
}

pub fn build_crypto_fixture(
    verification_day: i64,
    run: usize,
) -> Result<CryptoFixture, BenchmarkError> {
    let (education_public, mut education_issuer) = bootstrap_education_issuer()?;

    let (employment_public, mut employment_issuer) = bootstrap_employment_issuer()?;

    let holder_secret = HolderLinkSecret::generate();

    let prepared = prepare_education_blind_request(&education_public, &holder_secret)?;

    let (blind_request, continuation) = prepared.into_parts();

    let response = blind_issue_education(
        &mut education_issuer,
        &blind_request,
        &revocation_id("EDU0", run as u64),
        &EducationCredentialData {
            isced_level: 6,

            degree_name: "B.Tech".to_owned(),

            field_of_study: "Computer Engineering".to_owned(),

            graduation_day: verification_day - 400,

            valid_from_day: verification_day - 30,

            valid_until_day: verification_day + 365,
        },
    )?;

    let education = finalize_blind_credential(&response, continuation)?;

    let prepared = prepare_employment_blind_request(&employment_public, &holder_secret)?;

    let (blind_request, continuation) = prepared.into_parts();

    let response = blind_issue_employment(
        &mut employment_issuer,
        &blind_request,
        &revocation_id("EMP0", run as u64),
        &EmploymentIncomeCredentialData {
            annual_income_inr: 1_200_000,

            employment_start_day: verification_day - 100,

            valid_from_day: verification_day - 30,

            valid_until_day: verification_day + 365,
        },
    )?;

    let employment = finalize_blind_credential(&response, continuation)?;

    Ok(CryptoFixture {
        education_public,

        employment_public,

        education,

        employment,
    })
}

pub fn make_request(
    run: usize,
    iteration: usize,
    verification_day: i64,
) -> Result<VerificationRequestV1, BenchmarkError> {
    let request_id = RequestId::new(format!("benchmark-r{run}-i{iteration}"))
        .map_err(|_| BenchmarkError::Fixture("invalid benchmark request id"))?;

    let nonce = deterministic_nonce(run, iteration);

    let created_at = verification_day
        .checked_mul(86_400)
        .ok_or(BenchmarkError::Fixture("benchmark timestamp overflow"))?;

    Ok(VerificationRequestV1 {
        version: RequestVersion::new(protocol::constants::REQUEST_VERSION)
            .map_err(|_| BenchmarkError::Fixture("invalid request version"))?,

        request_id,

        verifier: VerifierContextV1 {
            did: Did::new("did:web:benchmark-verifier.example")
                .map_err(|_| BenchmarkError::Fixture("invalid benchmark verifier DID"))?,

            audience: Audience::new("https://benchmark-verifier.example")
                .map_err(|_| BenchmarkError::Fixture("invalid benchmark audience"))?,
        },

        created_at,

        expires_at: created_at + protocol::constants::REQUEST_DEFAULT_LIFETIME_SECONDS,

        verification_day,

        nonce: RequestNonce::new(protocol::encode_request_nonce(&nonce))
            .map_err(|_| BenchmarkError::Fixture("invalid benchmark nonce"))?,

        proof_profile: ProofProfileId::new(protocol::constants::PROOF_PROFILE)
            .map_err(|_| BenchmarkError::Fixture("invalid benchmark proof profile"))?,

        policy: VerificationPolicyV1 {
            policy_id: PolicyId::new("employment-eligibility-v1")
                .map_err(|_| BenchmarkError::Fixture("invalid benchmark policy id"))?,

            policy_version: PolicyVersion::new(1),

            education: EducationPolicyV1 {
                credential_profile: CredentialProfileId::new(education::PROFILE_ID)
                    .map_err(|_| BenchmarkError::Fixture("invalid education profile"))?,

                accepted_definition_digests: vec![digest(0x11)?],

                minimum_isced_level: protocol::constants::MINIMUM_ISCED_LEVEL,

                maximum_isced_level: protocol::constants::MAXIMUM_ISCED_LEVEL,
            },

            employment: EmploymentPolicyV1 {
                credential_profile: CredentialProfileId::new(employment_income::PROFILE_ID)
                    .map_err(|_| BenchmarkError::Fixture("invalid employment profile"))?,

                accepted_definition_digests: vec![digest(0x22)?],

                minimum_annual_income_inr: protocol::constants::DEFAULT_MINIMUM_ANNUAL_INCOME_INR,
            },

            require_same_holder_binding: true,

            require_current_validity: true,
        },
    })
}

pub fn create_scenario_artifact(
    scenario: BenchmarkScenario,
    fixture: &CryptoFixture,
    request: &VerificationRequestV1,
) -> Result<ScenarioArtifact, BenchmarkError> {
    match scenario {
        BenchmarkScenario::B0 => Ok(ScenarioArtifact::FullDisclosure(
            create_full_disclosure_baseline(
                &fixture.education,
                &fixture.employment,
                &fixture.education_public,
                &fixture.employment_public,
                request,
            )?,
        )),

        BenchmarkScenario::B1 => Ok(ScenarioArtifact::SingleProof(
            create_benchmark_presentation(
                BenchmarkProofScenario::B1EducationOnly,
                &fixture.education,
                &fixture.employment,
                &fixture.education_public,
                &fixture.employment_public,
                request,
            )?,
        )),

        BenchmarkScenario::B2 => Ok(ScenarioArtifact::SingleProof(
            create_benchmark_presentation(
                BenchmarkProofScenario::B2EmploymentOnly,
                &fixture.education,
                &fixture.employment,
                &fixture.education_public,
                &fixture.employment_public,
                request,
            )?,
        )),

        BenchmarkScenario::B3 => {
            let education = create_benchmark_presentation(
                BenchmarkProofScenario::B1EducationOnly,
                &fixture.education,
                &fixture.employment,
                &fixture.education_public,
                &fixture.employment_public,
                request,
            )?;

            let employment = create_benchmark_presentation(
                BenchmarkProofScenario::B2EmploymentOnly,
                &fixture.education,
                &fixture.employment,
                &fixture.education_public,
                &fixture.employment_public,
                request,
            )?;

            Ok(ScenarioArtifact::IndependentProofs {
                education,

                employment,
            })
        }

        BenchmarkScenario::B4 => Ok(ScenarioArtifact::SingleProof(
            create_benchmark_presentation(
                BenchmarkProofScenario::B4CompoundWithoutEquality,
                &fixture.education,
                &fixture.employment,
                &fixture.education_public,
                &fixture.employment_public,
                request,
            )?,
        )),

        BenchmarkScenario::B5 => Ok(ScenarioArtifact::SingleProof(
            create_benchmark_presentation(
                BenchmarkProofScenario::B5FinalCompound,
                &fixture.education,
                &fixture.employment,
                &fixture.education_public,
                &fixture.employment_public,
                request,
            )?,
        )),

        BenchmarkScenario::B6 => Ok(ScenarioArtifact::SingleProof(
            create_benchmark_presentation(
                BenchmarkProofScenario::B6FinalCompoundDisclosedDegree,
                &fixture.education,
                &fixture.employment,
                &fixture.education_public,
                &fixture.employment_public,
                request,
            )?,
        )),
    }
}

pub fn verify_scenario_artifact(
    scenario: BenchmarkScenario,
    artifact: &ScenarioArtifact,
    fixture: &CryptoFixture,
    request: &VerificationRequestV1,
) -> Result<(), BenchmarkError> {
    match (scenario, artifact) {
        (BenchmarkScenario::B0, ScenarioArtifact::FullDisclosure(payload)) => {
            verify_full_disclosure_baseline(
                payload,
                &fixture.education_public,
                &fixture.employment_public,
                request,
            )?;
        }

        (BenchmarkScenario::B1, ScenarioArtifact::SingleProof(payload)) => {
            verify_benchmark_presentation(
                BenchmarkProofScenario::B1EducationOnly,
                payload,
                &fixture.education_public,
                &fixture.employment_public,
                request,
            )?;
        }

        (BenchmarkScenario::B2, ScenarioArtifact::SingleProof(payload)) => {
            verify_benchmark_presentation(
                BenchmarkProofScenario::B2EmploymentOnly,
                payload,
                &fixture.education_public,
                &fixture.employment_public,
                request,
            )?;
        }

        (
            BenchmarkScenario::B3,
            ScenarioArtifact::IndependentProofs {
                education,
                employment,
            },
        ) => {
            verify_benchmark_presentation(
                BenchmarkProofScenario::B1EducationOnly,
                education,
                &fixture.education_public,
                &fixture.employment_public,
                request,
            )?;

            verify_benchmark_presentation(
                BenchmarkProofScenario::B2EmploymentOnly,
                employment,
                &fixture.education_public,
                &fixture.employment_public,
                request,
            )?;
        }

        (BenchmarkScenario::B4, ScenarioArtifact::SingleProof(payload)) => {
            verify_benchmark_presentation(
                BenchmarkProofScenario::B4CompoundWithoutEquality,
                payload,
                &fixture.education_public,
                &fixture.employment_public,
                request,
            )?;
        }

        (BenchmarkScenario::B5, ScenarioArtifact::SingleProof(payload)) => {
            verify_benchmark_presentation(
                BenchmarkProofScenario::B5FinalCompound,
                payload,
                &fixture.education_public,
                &fixture.employment_public,
                request,
            )?;
        }

        (BenchmarkScenario::B6, ScenarioArtifact::SingleProof(payload)) => {
            verify_benchmark_presentation(
                BenchmarkProofScenario::B6FinalCompoundDisclosedDegree,
                payload,
                &fixture.education_public,
                &fixture.employment_public,
                request,
            )?;
        }

        _ => {
            return Err(BenchmarkError::Fixture("scenario artifact type mismatch"));
        }
    }

    Ok(())
}

fn digest(byte: u8) -> Result<IssuerDefinitionDigest, BenchmarkError> {
    IssuerDefinitionDigest::new(protocol::encode_issuer_definition_digest(&[byte; 32]))
        .map_err(|_| BenchmarkError::Fixture("invalid fixture definition digest"))
}

fn deterministic_nonce(run: usize, iteration: usize) -> [u8; 32] {
    let mut hasher = Sha256::new();

    hasher.update(b"PPDIDZKP-M8-BENCHMARK-NONCE-V1\0");

    hasher.update(run.to_be_bytes());

    hasher.update(iteration.to_be_bytes());

    hasher.finalize().into()
}

pub fn revocation_id(prefix: &str, counter: u64) -> String {
    format!("{prefix}{counter:012}")
}

pub struct TempDirectory {
    path: PathBuf,
}

impl TempDirectory {
    pub fn new(label: &str) -> Result<Self, BenchmarkError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| BenchmarkError::Fixture("system clock is before UNIX epoch"))?
            .as_nanos();

        let path =
            std::env::temp_dir().join(format!("ppdidzkp-m8-{label}-{}-{now}", std::process::id(),));

        std::fs::create_dir_all(&path)?;

        Ok(Self { path })
    }

    pub fn path(&self) -> &std::path::Path {
        &self.path
    }
}

impl Drop for TempDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}
