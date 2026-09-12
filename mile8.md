Milestone 8 is the benchmark and comparative-baseline milestone. I am basing this on your current `main` at commit `b256f20c4e9cdda66cb5b224524997f75826cc66`, which contains the Milestone 7 security work. 

The frozen plan requires automated B0 through B6 scenarios, with B7 optional. It also requires machine-readable raw results, a reproducible environment manifest, and explicitly says we must not invent benchmark targets before measurement.  

The final methodology requires release builds, at least 5 warmups, normally 100 measured operations per scenario, at least 3 complete repetitions, and distribution statistics such as median, p95, minimum, maximum, and standard deviation. 

The mandatory metrics include issuance substeps, proof generation, proof verification, presentation size, end-to-end latency, proving/verification RSS, DID cold/warm resolution, wallet unlock/KDF latency, and disclosed attributes. 

One architectural point matters before the code: B1, B2, B4, and B6 use intentionally different cryptographic relations. Your M7 ownership test forbids `credx` outside `crypto-adapter`, so these benchmark relations must also remain inside `crypto-adapter`. 

# 1. Update root `Cargo.toml`

Add `benchmark-core` to the workspace.

```toml
[workspace]
resolver = "2"

members = [
    "crates/domain-model",
    "crates/credential-profiles",
    "crates/protocol",
    "crates/crypto-adapter",
    "crates/did-resolver",
    "crates/issuer-definition",
    "crates/trust-policy",
    "crates/issuer-service",
    "crates/wallet-core",
    "crates/request-auth",
    "crates/verifier-core",
    "crates/benchmark-core",
    "apps/university-issuer",
    "apps/employer-issuer",
    "apps/verifier-service",
    "apps/holder-wallet/src-tauri",
    "tools/milestone3-wallet-cli",
]

# archived validation code remains a standalone cargo package and must not
# inherit dependency resolution or lock state from the production workspace.
exclude = [
    "experiments/iteration4-poc",
]

[workspace.package]
edition = "2024"
rust-version = "1.95.0"
license = "MIT"

[workspace.dependencies]
axum = "=0.8.9"

argon2 = "=0.5.3"

base64 = "=0.22.1"

blsful = "=3.0.0-pre8"

chacha20poly1305 = "=0.11.0"

clap = {
    version = "4.5",
    features = ["derive"]
}

credx = {
    git = "https://github.com/anoncreds/anoncreds-v2-rs",
    rev = "691297a7f9ffcc1f51a5d30741086402d64544c9"
}

ed25519-dalek = {
    version = "=2.2.0",
    features = ["rand_core"]
}

indexmap = "2"

percent-encoding = "2.3"

rand_core = {
    version = "0.6",
    features = ["getrandom"]
}

reqwest = {
    version = "0.12",
    default-features = false,
    features = [
        "json",
        "rustls-tls",
    ]
}

rusqlite = {
    version = "=0.40.2",
    features = ["bundled"],
}

serde = {
    version = "1",
    features = ["derive"]
}

serde_bare = "=0.5.0"

serde_json = "1"

serde_json_canonicalizer = "=0.3.2"

sha2 = "=0.10.9"

tauri = "2.11"

tauri-build = "2.6"

thiserror = "2"

tokio = {
    version = "1",
    features = [
        "io-util",
        "macros",
        "net",
        "rt-multi-thread",
        "sync",
        "time",
    ]
}

tower = {
    version = "0.5",
    features = ["util"]
}

uuid = {
    version = "=1.26.0",
    features = ["v4"],
}

url = "2"

zeroize = "1.8"
```

No new third-party benchmark framework is necessary. This keeps the benchmark runner simple and ensures raw timing data is under our control.

---

# 2. Update `crates/crypto-adapter/src/errors.rs`

Append these variants immediately before the closing `}` of `CryptoAdapterError`:

```rust
    #[error("full-disclosure baseline serialization failed")]
    FullDisclosureSerializationFailed,

    #[error("full-disclosure baseline deserialization failed")]
    FullDisclosureDeserializationFailed,

    #[error("full-disclosure baseline structure is invalid")]
    FullDisclosureStructureInvalid,

    #[error("full-disclosure credential signature verification failed")]
    FullDisclosureCryptoInvalid,

    #[error("full-disclosure policy evaluation failed")]
    FullDisclosurePolicyUnsatisfied,
```

Do not change the existing errors.

---

# 3. Create `crates/crypto-adapter/src/benchmark.rs`

This is the cryptographic part of M8.

The scenarios correspond exactly to the frozen plan:

B1 is one education signature proof with ISCED and validity, B2 is the analogous employment proof, B4 contains both credentials and all ranges without equality, B5 is the actual production compound relation, and B6 adds degree disclosure.     

```rust
//! benchmark-only cryptographic comparison relations
//!
//! These relations exist only for Milestone-8 comparative evaluation.
//! Production verification continues to use `compile_presentation_schema`
//! and `create_compound_presentation`.
//!
//! Keeping these variants inside crypto-adapter preserves the architectural
//! rule that backend-specific anonymous-credential types never escape this crate.

use std::{
    collections::BTreeSet,
    panic::{AssertUnwindSafe, catch_unwind},
};

use credx::{
    claim::ClaimData,
    create_domain_proof_generator,
    knox::{
        bbs::BbsScheme,
        short_group_sig_core::short_group_traits::Signature as _,
    },
    presentation::{
        Presentation, PresentationCredential, PresentationProofs, PresentationSchema,
    },
    statement::{
        CommitmentStatement, EqualityStatement, RangeStatement, SignatureStatement, Statements,
    },
};

use credential_profiles::{
    education, employment_income, indexes, validate_frozen_layout,
};

use domain_model::VerificationRequestV1;

use indexmap::{IndexMap, indexmap};

use protocol::{
    EQ_HOLDER_LINK_SECRET, RangeLogicalName, SIG_EDUCATION, SIG_EMPLOYMENT,
    decode_base64url_no_pad, decode_request_nonce, encode_base64url_no_pad,
    presentation_schema_id, range_blinder_generator_domain,
    range_message_generator_domain, validate_request_v1,
};

use protocol::constants::{
    MAX_PRESENTATION_BASE64URL_CHARS, MAX_PRESENTATION_DECODED_BYTES,
};

use crate::{
    BbsCredential, BbsIssuerPublic, CompiledPresentationSchema, CryptoAdapterError,
    backend_schema::{
        education_issuer_schema_matches, employment_issuer_schema_matches,
        to_backend_isize,
    },
    compile_presentation_schema, create_compound_presentation,
    decode_presentation_bounded, verify_decoded_presentation,
};

pub const FULL_DISCLOSURE_BASELINE_VERSION: &str =
    "PPDIDZKP-BENCHMARK-FULL-DISCLOSURE-V1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BenchmarkProofScenario {
    B1EducationOnly,
    B2EmploymentOnly,
    B4CompoundWithoutEquality,
    B5FinalCompound,
    B6FinalCompoundDisclosedDegree,
}

impl BenchmarkProofScenario {
    pub const fn id(self) -> &'static str {
        match self {
            Self::B1EducationOnly => "B1",
            Self::B2EmploymentOnly => "B2",
            Self::B4CompoundWithoutEquality => "B4",
            Self::B5FinalCompound => "B5",
            Self::B6FinalCompoundDisclosedDegree => "B6",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::B1EducationOnly => "education proof only",
            Self::B2EmploymentOnly => "employment proof only",
            Self::B4CompoundWithoutEquality => "compound without equality",
            Self::B5FinalCompound => "final compound",
            Self::B6FinalCompoundDisclosedDegree => {
                "final compound with disclosed degree"
            }
        }
    }

    pub const fn disclosed_attribute_count(self) -> usize {
        match self {
            Self::B6FinalCompoundDisclosedDegree => 1,
            _ => 0,
        }
    }

    const fn uses_education(self) -> bool {
        !matches!(self, Self::B2EmploymentOnly)
    }

    const fn uses_employment(self) -> bool {
        !matches!(self, Self::B1EducationOnly)
    }

    const fn includes_equality(self) -> bool {
        matches!(
            self,
            Self::B5FinalCompound | Self::B6FinalCompoundDisclosedDegree
        )
    }
}

#[derive(Clone, Copy)]
struct BenchmarkRangeSpec {
    signature_id: &'static str,
    claim: usize,
    logical_name: RangeLogicalName,
    lower: Option<isize>,
    upper: Option<isize>,
}

pub fn create_benchmark_presentation(
    scenario: BenchmarkProofScenario,
    education: &BbsCredential,
    employment: &BbsCredential,
    education_public: &BbsIssuerPublic,
    employment_public: &BbsIssuerPublic,
    request: &VerificationRequestV1,
) -> Result<String, CryptoAdapterError> {
    // B5 must be the exact production path. This prevents the benchmark from
    // accidentally measuring a subtly different "final" relation.
    if scenario == BenchmarkProofScenario::B5FinalCompound {
        return create_compound_presentation(
            education,
            employment,
            education_public,
            employment_public,
            request,
        );
    }

    if scenario.uses_education()
        && !education_public.static_identity_matches_backend(&education.inner.issuer)?
    {
        return Err(CryptoAdapterError::CredentialIssuerMismatch);
    }

    if scenario.uses_employment()
        && !employment_public.static_identity_matches_backend(&employment.inner.issuer)?
    {
        return Err(CryptoAdapterError::CredentialIssuerMismatch);
    }

    let schema =
        compile_benchmark_schema(scenario, education_public, employment_public, request)?;

    let nonce = decode_request_nonce(&request.nonce)?;

    let mut credentials: IndexMap<String, PresentationCredential<BbsScheme>> =
        IndexMap::new();

    if scenario.uses_education() {
        credentials.insert(
            SIG_EDUCATION.to_owned(),
            education.inner.credential.clone().into(),
        );
    }

    if scenario.uses_employment() {
        credentials.insert(
            SIG_EMPLOYMENT.to_owned(),
            employment.inner.credential.clone().into(),
        );
    }

    let presentation = Presentation::create(&credentials, &schema.inner, &nonce)
        .map_err(|_| CryptoAdapterError::PresentationCreationFailed)?;

    encode_presentation(&presentation)
}

pub fn verify_benchmark_presentation(
    scenario: BenchmarkProofScenario,
    encoded: &str,
    education_public: &BbsIssuerPublic,
    employment_public: &BbsIssuerPublic,
    request: &VerificationRequestV1,
) -> Result<(), CryptoAdapterError> {
    if scenario == BenchmarkProofScenario::B5FinalCompound {
        let schema =
            compile_presentation_schema(education_public, employment_public, request)?;

        let decoded = decode_presentation_bounded(
            protocol::constants::PRESENTATION_ENVELOPE_VERSION,
            protocol::constants::PROOF_PROFILE,
            encoded,
            &schema,
        )?;

        return verify_decoded_presentation(&decoded, &schema, request);
    }

    let schema =
        compile_benchmark_schema(scenario, education_public, employment_public, request)?;

    let presentation = decode_benchmark_presentation(encoded, &schema)?;

    let nonce = decode_request_nonce(&request.nonce)?;

    let result = catch_unwind(AssertUnwindSafe(|| {
        presentation.verify(&schema.inner, &nonce)
    }));

    match result {
        Ok(Ok(())) => Ok(()),

        Ok(Err(_)) | Err(_) => Err(CryptoAdapterError::PresentationCryptoInvalid),
    }
}

pub fn create_full_disclosure_baseline(
    education: &BbsCredential,
    employment: &BbsCredential,
    education_public: &BbsIssuerPublic,
    employment_public: &BbsIssuerPublic,
    request: &VerificationRequestV1,
) -> Result<Vec<u8>, CryptoAdapterError> {
    validate_benchmark_inputs(education_public, employment_public, request)?;

    ensure_credential_issuer(education, education_public)?;
    ensure_credential_issuer(employment, employment_public)?;

    let request_digest = protocol::request_digest(request)?.to_base64url();

    let wire = serde_json::json!({
        "version": FULL_DISCLOSURE_BASELINE_VERSION,
        "request_digest": request_digest,
        "education": education.to_json_value()?,
        "employment": employment.to_json_value()?,
    });

    serde_json::to_vec(&wire)
        .map_err(|_| CryptoAdapterError::FullDisclosureSerializationFailed)
}

pub fn verify_full_disclosure_baseline(
    encoded: &[u8],
    education_public: &BbsIssuerPublic,
    employment_public: &BbsIssuerPublic,
    request: &VerificationRequestV1,
) -> Result<(), CryptoAdapterError> {
    validate_benchmark_inputs(education_public, employment_public, request)?;

    let wire = serde_json::from_slice::<serde_json::Value>(encoded)
        .map_err(|_| CryptoAdapterError::FullDisclosureDeserializationFailed)?;

    let object = wire
        .as_object()
        .ok_or(CryptoAdapterError::FullDisclosureStructureInvalid)?;

    if object
        .get("version")
        .and_then(serde_json::Value::as_str)
        != Some(FULL_DISCLOSURE_BASELINE_VERSION)
    {
        return Err(CryptoAdapterError::FullDisclosureStructureInvalid);
    }

    let expected_request_digest =
        protocol::request_digest(request)?.to_base64url();

    if object
        .get("request_digest")
        .and_then(serde_json::Value::as_str)
        != Some(expected_request_digest.as_str())
    {
        return Err(CryptoAdapterError::FullDisclosureStructureInvalid);
    }

    let education_value = object
        .get("education")
        .ok_or(CryptoAdapterError::FullDisclosureStructureInvalid)?;

    let employment_value = object
        .get("employment")
        .ok_or(CryptoAdapterError::FullDisclosureStructureInvalid)?;

    let education =
        BbsCredential::from_json_value(education_value)
            .map_err(|_| CryptoAdapterError::FullDisclosureDeserializationFailed)?;

    let employment =
        BbsCredential::from_json_value(employment_value)
            .map_err(|_| CryptoAdapterError::FullDisclosureDeserializationFailed)?;

    ensure_credential_issuer(&education, education_public)?;
    ensure_credential_issuer(&employment, employment_public)?;

    verify_full_credential_signature(&education, education_public)?;
    verify_full_credential_signature(&employment, employment_public)?;

    evaluate_full_disclosure_policy(&education, &employment, request)
}

fn compile_benchmark_schema(
    scenario: BenchmarkProofScenario,
    education_public: &BbsIssuerPublic,
    employment_public: &BbsIssuerPublic,
    request: &VerificationRequestV1,
) -> Result<CompiledPresentationSchema, CryptoAdapterError> {
    if scenario == BenchmarkProofScenario::B5FinalCompound {
        return compile_presentation_schema(
            education_public,
            employment_public,
            request,
        );
    }

    validate_benchmark_inputs(
        education_public,
        employment_public,
        request,
    )?;

    let education_min = to_backend_isize(
        "policy.education.minimum_isced_level",
        request.policy.education.minimum_isced_level,
    )?;

    let education_max = to_backend_isize(
        "policy.education.maximum_isced_level",
        request.policy.education.maximum_isced_level,
    )?;

    let minimum_income = to_backend_isize(
        "policy.employment.minimum_annual_income_inr",
        request.policy.employment.minimum_annual_income_inr,
    )?;

    let verification_day =
        to_backend_isize("verification_day", request.verification_day)?;

    let mut statements: Vec<Statements<BbsScheme>> = Vec::new();

    if scenario.uses_education() {
        let mut disclosed = BTreeSet::new();

        if scenario
            == BenchmarkProofScenario::B6FinalCompoundDisclosedDegree
        {
            disclosed.insert(
                education::CLAIM_LABELS[
                    indexes::education::DEGREE_NAME
                ]
                .to_owned(),
            );
        }

        statements.push(
            SignatureStatement {
                disclosed,

                id: SIG_EDUCATION.to_owned(),

                issuer: education_public
                    .as_backend()
                    .clone(),
            }
            .into(),
        );
    }

    if scenario.uses_employment() {
        statements.push(
            SignatureStatement {
                disclosed: BTreeSet::new(),

                id: SIG_EMPLOYMENT.to_owned(),

                issuer: employment_public
                    .as_backend()
                    .clone(),
            }
            .into(),
        );
    }

    if scenario.includes_equality() {
        statements.push(
            EqualityStatement {
                id: EQ_HOLDER_LINK_SECRET.to_owned(),

                ref_id_claim_index: indexmap! {
                    SIG_EDUCATION.to_owned()
                        => indexes::education::HOLDER_LINK_SECRET,

                    SIG_EMPLOYMENT.to_owned()
                        => indexes::employment_income::HOLDER_LINK_SECRET,
                },
            }
            .into(),
        );
    }

    let ranges = [
        BenchmarkRangeSpec {
            signature_id: SIG_EDUCATION,

            claim: indexes::education::ISCED_LEVEL,

            logical_name:
                RangeLogicalName::EducationIscedLevel,

            lower: Some(education_min),

            upper: Some(education_max),
        },
        BenchmarkRangeSpec {
            signature_id: SIG_EMPLOYMENT,

            claim:
                indexes::employment_income::ANNUAL_INCOME_INR,

            logical_name:
                RangeLogicalName::EmploymentAnnualIncomeInr,

            lower: Some(minimum_income),

            upper: None,
        },
        BenchmarkRangeSpec {
            signature_id: SIG_EDUCATION,

            claim: indexes::education::VALID_FROM_DAY,

            logical_name:
                RangeLogicalName::EducationValidFromDay,

            lower: None,

            upper: Some(verification_day),
        },
        BenchmarkRangeSpec {
            signature_id: SIG_EDUCATION,

            claim: indexes::education::VALID_UNTIL_DAY,

            logical_name:
                RangeLogicalName::EducationValidUntilDay,

            lower: Some(verification_day),

            upper: None,
        },
        BenchmarkRangeSpec {
            signature_id: SIG_EMPLOYMENT,

            claim:
                indexes::employment_income::VALID_FROM_DAY,

            logical_name:
                RangeLogicalName::EmploymentValidFromDay,

            lower: None,

            upper: Some(verification_day),
        },
        BenchmarkRangeSpec {
            signature_id: SIG_EMPLOYMENT,

            claim:
                indexes::employment_income::VALID_UNTIL_DAY,

            logical_name:
                RangeLogicalName::EmploymentValidUntilDay,

            lower: Some(verification_day),

            upper: None,
        },
    ];

    for spec in ranges {
        let include = match scenario {
            BenchmarkProofScenario::B1EducationOnly => {
                spec.signature_id == SIG_EDUCATION
            }

            BenchmarkProofScenario::B2EmploymentOnly => {
                spec.signature_id == SIG_EMPLOYMENT
            }

            BenchmarkProofScenario::B4CompoundWithoutEquality
            | BenchmarkProofScenario::B6FinalCompoundDisclosedDegree => {
                true
            }

            BenchmarkProofScenario::B5FinalCompound => unreachable!(
                "B5 is delegated to the production compiler"
            ),
        };

        if include {
            let (commitment, range) =
                compile_benchmark_range_pair(spec);

            statements.push(commitment);

            statements.push(range);
        }
    }

    ensure_unique_statement_ids(&statements)?;

    let base_schema_id =
        presentation_schema_id(request)?;

    let schema_id = format!(
        "{base_schema_id}:benchmark:{}",
        scenario.id(),
    );

    let inner =
        PresentationSchema::new_with_id(
            &statements,
            &schema_id,
        );

    Ok(CompiledPresentationSchema { inner })
}

fn compile_benchmark_range_pair(
    spec: BenchmarkRangeSpec,
) -> (
    Statements<BbsScheme>,
    Statements<BbsScheme>,
) {
    let commitment_id =
        spec.logical_name
            .commitment_statement_id();

    let range_id =
        spec.logical_name
            .range_statement_id();

    let message_domain =
        range_message_generator_domain(
            spec.logical_name,
        );

    let blinder_domain =
        range_blinder_generator_domain(
            spec.logical_name,
        );

    let commitment =
        CommitmentStatement {
            id: commitment_id.to_owned(),

            reference_id:
                spec.signature_id.to_owned(),

            claim: spec.claim,

            message_generator:
                create_domain_proof_generator(
                    message_domain.as_bytes(),
                ),

            blinder_generator:
                create_domain_proof_generator(
                    blinder_domain.as_bytes(),
                ),
        };

    let range =
        RangeStatement {
            id: range_id.to_owned(),

            reference_id:
                commitment_id.to_owned(),

            signature_id:
                spec.signature_id.to_owned(),

            claim: spec.claim,

            lower: spec.lower,

            upper: spec.upper,
        };

    (
        commitment.into(),
        range.into(),
    )
}

fn validate_benchmark_inputs(
    education_public: &BbsIssuerPublic,
    employment_public: &BbsIssuerPublic,
    request: &VerificationRequestV1,
) -> Result<(), CryptoAdapterError> {
    validate_request_v1(request)?;

    validate_frozen_layout()
        .map_err(|_| {
            CryptoAdapterError::
                ProfileLayoutInvariantViolation
        })?;

    if request
        .policy
        .education
        .credential_profile
        .as_str()
        != education::PROFILE_ID
    {
        return Err(
            CryptoAdapterError::
                UnsupportedCredentialProfile {
                    slot: "education",

                    expected:
                        education::PROFILE_ID,

                    found: request
                        .policy
                        .education
                        .credential_profile
                        .as_str()
                        .to_owned(),
                },
        );
    }

    if request
        .policy
        .employment
        .credential_profile
        .as_str()
        != employment_income::PROFILE_ID
    {
        return Err(
            CryptoAdapterError::
                UnsupportedCredentialProfile {
                    slot: "employment",

                    expected:
                        employment_income::PROFILE_ID,

                    found: request
                        .policy
                        .employment
                        .credential_profile
                        .as_str()
                        .to_owned(),
                },
        );
    }

    if !education_issuer_schema_matches(
        education_public.as_backend(),
    )? {
        return Err(
            CryptoAdapterError::
                IssuerSchemaMismatch {
                    slot: "education",

                    profile:
                        education::PROFILE_ID,
                },
        );
    }

    if !employment_issuer_schema_matches(
        employment_public.as_backend(),
    )? {
        return Err(
            CryptoAdapterError::
                IssuerSchemaMismatch {
                    slot: "employment",

                    profile:
                        employment_income::
                            PROFILE_ID,
                },
        );
    }

    Ok(())
}

fn ensure_credential_issuer(
    credential: &BbsCredential,
    public: &BbsIssuerPublic,
) -> Result<(), CryptoAdapterError> {
    if !public.static_identity_matches_backend(
        &credential.inner.issuer,
    )? {
        return Err(
            CryptoAdapterError::
                CredentialIssuerMismatch,
        );
    }

    Ok(())
}

fn ensure_unique_statement_ids(
    statements: &[Statements<BbsScheme>],
) -> Result<(), CryptoAdapterError> {
    let mut ids =
        BTreeSet::new();

    for statement in statements {
        if !ids.insert(statement.id()) {
            return Err(
                CryptoAdapterError::
                    StatementIdCollision,
            );
        }
    }

    Ok(())
}

fn encode_presentation(
    presentation: &Presentation<BbsScheme>,
) -> Result<String, CryptoAdapterError> {
    let bytes =
        serde_bare::to_vec(presentation)
            .map_err(|_| {
                CryptoAdapterError::
                    PresentationSerializationFailed
            })?;

    if bytes.len()
        > MAX_PRESENTATION_DECODED_BYTES
    {
        return Err(
            CryptoAdapterError::
                PresentationTooLarge,
        );
    }

    let encoded =
        encode_base64url_no_pad(&bytes);

    if encoded.len()
        > MAX_PRESENTATION_BASE64URL_CHARS
    {
        return Err(
            CryptoAdapterError::
                PresentationTooLarge,
        );
    }

    Ok(encoded)
}

fn decode_benchmark_presentation(
    encoded: &str,
    schema: &CompiledPresentationSchema,
) -> Result<Presentation<BbsScheme>, CryptoAdapterError> {
    if encoded.len()
        > MAX_PRESENTATION_BASE64URL_CHARS
    {
        return Err(
            CryptoAdapterError::
                PresentationTooLarge,
        );
    }

    let bytes =
        decode_base64url_no_pad(
            "benchmark.presentation",
            encoded,
        )
        .map_err(|_| {
            CryptoAdapterError::
                PresentationDeserializationFailed
        })?;

    if bytes.len()
        > MAX_PRESENTATION_DECODED_BYTES
    {
        return Err(
            CryptoAdapterError::
                PresentationTooLarge,
        );
    }

    let decoded =
        catch_unwind(
            AssertUnwindSafe(|| {
                let presentation =
                    serde_bare::from_slice::<
                        Presentation<BbsScheme>,
                    >(&bytes)
                    .map_err(|_| {
                        CryptoAdapterError::
                            PresentationDeserializationFailed
                    })?;

                validate_benchmark_structure(
                    &presentation,
                    schema,
                )?;

                Ok::<
                    Presentation<BbsScheme>,
                    CryptoAdapterError,
                >(presentation)
            }),
        );

    match decoded {
        Ok(Ok(presentation)) => Ok(presentation),

        Ok(Err(error)) => Err(error),

        Err(_) => Err(
            CryptoAdapterError::
                PresentationDeserializationFailed,
        ),
    }
}

fn validate_benchmark_structure(
    presentation: &Presentation<BbsScheme>,
    schema: &CompiledPresentationSchema,
) -> Result<(), CryptoAdapterError> {
    if presentation.proofs.len()
        != schema.inner.statements.len()
    {
        return Err(
            CryptoAdapterError::
                PresentationStructureInvalid,
        );
    }

    let mut expected_disclosures:
        IndexMap<String, BTreeSet<String>> =
        IndexMap::new();

    for (id, statement) in
        &schema.inner.statements
    {
        let proof =
            presentation
                .proofs
                .get(id)
                .ok_or(
                    CryptoAdapterError::
                        PresentationStructureInvalid,
                )?;

        if proof.id() != id
            || !proof_matches_statement(
                statement,
                proof,
            )
        {
            return Err(
                CryptoAdapterError::
                    PresentationStructureInvalid,
            );
        }

        if let Statements::Signature(signature) =
            statement
        {
            expected_disclosures.insert(
                id.clone(),
                signature.disclosed.clone(),
            );
        }
    }

    if presentation
        .disclosed_messages
        .len()
        != expected_disclosures.len()
    {
        return Err(
            CryptoAdapterError::
                PresentationStructureInvalid,
        );
    }

    for (
        signature_id,
        expected_labels,
    ) in expected_disclosures
    {
        let actual =
            presentation
                .disclosed_messages
                .get(&signature_id)
                .ok_or(
                    CryptoAdapterError::
                        PresentationStructureInvalid,
                )?;

        let actual_labels:
            BTreeSet<String> =
            actual.keys()
                .cloned()
                .collect();

        if actual_labels != expected_labels {
            return Err(
                CryptoAdapterError::
                    PresentationStructureInvalid,
            );
        }
    }

    Ok(())
}

fn proof_matches_statement(
    statement: &Statements<BbsScheme>,
    proof: &PresentationProofs<BbsScheme>,
) -> bool {
    matches!(
        (statement, proof),

        (
            Statements::Signature(_),
            PresentationProofs::Signature(_)
        )
            | (
                Statements::Equality(_),
                PresentationProofs::Equality(_)
            )
            | (
                Statements::Commitment(_),
                PresentationProofs::Commitment(_)
            )
            | (
                Statements::Range(_),
                PresentationProofs::Range(_)
            )
            | (
                Statements::Revocation(_),
                PresentationProofs::Revocation(_)
            )
            | (
                Statements::VerifiableEncryption(_),
                PresentationProofs::VerifiableEncryption(_)
            )
            | (
                Statements::Membership(_),
                PresentationProofs::Membership(_)
            )
            | (
                Statements::VerifiableEncryptionDecryption(_),
                PresentationProofs::VerifiableEncryptionDecryption(_)
            )
    )
}

fn verify_full_credential_signature(
    credential: &BbsCredential,
    expected_public: &BbsIssuerPublic,
) -> Result<(), CryptoAdapterError> {
    let messages =
        credential
            .inner
            .credential
            .claims
            .iter()
            .map(ClaimData::to_scalar)
            .collect::<Vec<_>>();

    credential
        .inner
        .credential
        .signature
        .verify(
            &expected_public
                .as_backend()
                .verifying_key,
            &messages,
        )
        .map_err(|_| {
            CryptoAdapterError::
                FullDisclosureCryptoInvalid
        })
}

fn evaluate_full_disclosure_policy(
    education: &BbsCredential,
    employment: &BbsCredential,
    request: &VerificationRequestV1,
) -> Result<(), CryptoAdapterError> {
    if education
        .inner
        .credential
        .claims
        .len()
        != education::CLAIM_COUNT
        || employment
            .inner
            .credential
            .claims
            .len()
            != employment_income::CLAIM_COUNT
    {
        return Err(
            CryptoAdapterError::
                FullDisclosureStructureInvalid,
        );
    }

    let education_holder =
        &education
            .inner
            .credential
            .claims[
                indexes::education::
                    HOLDER_LINK_SECRET
            ];

    let employment_holder =
        &employment
            .inner
            .credential
            .claims[
                indexes::employment_income::
                    HOLDER_LINK_SECRET
            ];

    if education_holder.to_scalar()
        != employment_holder.to_scalar()
    {
        return Err(
            CryptoAdapterError::
                FullDisclosurePolicyUnsatisfied,
        );
    }

    let isced_level =
        number_claim(
            education,
            indexes::education::ISCED_LEVEL,
        )?;

    let education_valid_from =
        number_claim(
            education,
            indexes::education::VALID_FROM_DAY,
        )?;

    let education_valid_until =
        number_claim(
            education,
            indexes::education::VALID_UNTIL_DAY,
        )?;

    let income =
        number_claim(
            employment,
            indexes::employment_income::
                ANNUAL_INCOME_INR,
        )?;

    let employment_valid_from =
        number_claim(
            employment,
            indexes::employment_income::
                VALID_FROM_DAY,
        )?;

    let employment_valid_until =
        number_claim(
            employment,
            indexes::employment_income::
                VALID_UNTIL_DAY,
        )?;

    let minimum_isced =
        to_backend_isize(
            "policy.education.minimum_isced_level",
            request
                .policy
                .education
                .minimum_isced_level,
        )?;

    let maximum_isced =
        to_backend_isize(
            "policy.education.maximum_isced_level",
            request
                .policy
                .education
                .maximum_isced_level,
        )?;

    let minimum_income =
        to_backend_isize(
            "policy.employment.minimum_annual_income_inr",
            request
                .policy
                .employment
                .minimum_annual_income_inr,
        )?;

    let verification_day =
        to_backend_isize(
            "verification_day",
            request.verification_day,
        )?;

    let satisfied =
        (minimum_isced..=maximum_isced)
            .contains(&isced_level)
            && income >= minimum_income
            && education_valid_from
                <= verification_day
            && education_valid_until
                >= verification_day
            && employment_valid_from
                <= verification_day
            && employment_valid_until
                >= verification_day;

    if !satisfied {
        return Err(
            CryptoAdapterError::
                FullDisclosurePolicyUnsatisfied,
        );
    }

    Ok(())
}

fn number_claim(
    credential: &BbsCredential,
    index: usize,
) -> Result<isize, CryptoAdapterError> {
    match credential
        .inner
        .credential
        .claims
        .get(index)
    {
        Some(ClaimData::Number(value)) => {
            Ok(value.value)
        }

        _ => Err(
            CryptoAdapterError::
                FullDisclosureStructureInvalid,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use credential_profiles::{
        education::EducationCredentialData,
        employment_income::EmploymentIncomeCredentialData,
    };

    use domain_model::{
        Audience, CredentialProfileId, Did,
        EducationPolicyV1, EmploymentPolicyV1,
        IssuerDefinitionDigest, PolicyId,
        PolicyVersion, ProofProfileId, RequestId,
        RequestNonce, RequestVersion,
        VerificationPolicyV1, VerifierContextV1,
    };

    use crate::{
        HolderLinkSecret, blind_issue_education,
        blind_issue_employment,
        bootstrap_education_issuer,
        bootstrap_employment_issuer,
        finalize_blind_credential,
        prepare_education_blind_request,
        prepare_employment_blind_request,
    };

    fn digest(
        value: u8,
    ) -> IssuerDefinitionDigest {
        IssuerDefinitionDigest::new(
            protocol::
                encode_issuer_definition_digest(
                    &[value; 32],
                ),
        )
        .unwrap()
    }

    fn request() -> VerificationRequestV1 {
        VerificationRequestV1 {
            version:
                RequestVersion::new(
                    protocol::constants::
                        REQUEST_VERSION,
                )
                .unwrap(),

            request_id:
                RequestId::new(
                    "benchmark-adapter-test",
                )
                .unwrap(),

            verifier: VerifierContextV1 {
                did:
                    Did::new(
                        "did:web:verifier.example",
                    )
                    .unwrap(),

                audience:
                    Audience::new(
                        "https://verifier.example",
                    )
                    .unwrap(),
            },

            created_at: 1_800_000_000,

            expires_at: 1_800_000_300,

            verification_day: 20_833,

            nonce:
                RequestNonce::new(
                    protocol::
                        encode_request_nonce(
                            &[0x55; 32],
                        ),
                )
                .unwrap(),

            proof_profile:
                ProofProfileId::new(
                    protocol::constants::
                        PROOF_PROFILE,
                )
                .unwrap(),

            policy: VerificationPolicyV1 {
                policy_id:
                    PolicyId::new(
                        "employment-eligibility-v1",
                    )
                    .unwrap(),

                policy_version:
                    PolicyVersion::new(1),

                education:
                    EducationPolicyV1 {
                        credential_profile:
                            CredentialProfileId::new(
                                education::PROFILE_ID,
                            )
                            .unwrap(),

                        accepted_definition_digests:
                            vec![digest(0x11)],

                        minimum_isced_level: 6,

                        maximum_isced_level: 8,
                    },

                employment:
                    EmploymentPolicyV1 {
                        credential_profile:
                            CredentialProfileId::new(
                                employment_income::
                                    PROFILE_ID,
                            )
                            .unwrap(),

                        accepted_definition_digests:
                            vec![digest(0x22)],

                        minimum_annual_income_inr:
                            800_000,
                    },

                require_same_holder_binding:
                    true,

                require_current_validity:
                    true,
            },
        }
    }

    fn credentials(
        same_holder: bool,
    ) -> (
        BbsIssuerPublic,
        BbsIssuerPublic,
        BbsCredential,
        BbsCredential,
    ) {
        let (
            education_public,
            mut education_issuer,
        ) =
            bootstrap_education_issuer()
                .unwrap();

        let (
            employment_public,
            mut employment_issuer,
        ) =
            bootstrap_employment_issuer()
                .unwrap();

        let education_secret =
            HolderLinkSecret::generate();

        let employment_secret =
            if same_holder {
                education_secret.clone()
            } else {
                HolderLinkSecret::generate()
            };

        let prepared =
            prepare_education_blind_request(
                &education_public,
                &education_secret,
            )
            .unwrap();

        let (
            blind_request,
            continuation,
        ) = prepared.into_parts();

        let response =
            blind_issue_education(
                &mut education_issuer,
                &blind_request,
                "EDU0000000000001",
                &EducationCredentialData {
                    isced_level: 6,

                    degree_name:
                        "B.Tech".to_owned(),

                    field_of_study:
                        "Computer Engineering"
                            .to_owned(),

                    graduation_day: 20_500,

                    valid_from_day: 20_700,

                    valid_until_day: 21_000,
                },
            )
            .unwrap();

        let education =
            finalize_blind_credential(
                &response,
                continuation,
            )
            .unwrap();

        let prepared =
            prepare_employment_blind_request(
                &employment_public,
                &employment_secret,
            )
            .unwrap();

        let (
            blind_request,
            continuation,
        ) = prepared.into_parts();

        let response =
            blind_issue_employment(
                &mut employment_issuer,
                &blind_request,
                "EMP0000000000001",
                &EmploymentIncomeCredentialData {
                    annual_income_inr:
                        1_200_000,

                    employment_start_day:
                        20_600,

                    valid_from_day:
                        20_700,

                    valid_until_day:
                        21_000,
                },
            )
            .unwrap();

        let employment =
            finalize_blind_credential(
                &response,
                continuation,
            )
            .unwrap();

        (
            education_public,
            employment_public,
            education,
            employment,
        )
    }

    #[test]
    fn all_mandatory_private_benchmark_relations_round_trip() {
        let (
            education_public,
            employment_public,
            education,
            employment,
        ) = credentials(true);

        let request = request();

        for scenario in [
            BenchmarkProofScenario::
                B1EducationOnly,

            BenchmarkProofScenario::
                B2EmploymentOnly,

            BenchmarkProofScenario::
                B4CompoundWithoutEquality,

            BenchmarkProofScenario::
                B5FinalCompound,

            BenchmarkProofScenario::
                B6FinalCompoundDisclosedDegree,
        ] {
            let presentation =
                create_benchmark_presentation(
                    scenario,
                    &education,
                    &employment,
                    &education_public,
                    &employment_public,
                    &request,
                )
                .unwrap();

            verify_benchmark_presentation(
                scenario,
                &presentation,
                &education_public,
                &employment_public,
                &request,
            )
            .unwrap();
        }
    }

    #[test]
    fn B4_isolates_cross_credential_equality_cost() {
        let (
            education_public,
            employment_public,
            education,
            employment,
        ) = credentials(false);

        let request = request();

        let b4 =
            create_benchmark_presentation(
                BenchmarkProofScenario::
                    B4CompoundWithoutEquality,
                &education,
                &employment,
                &education_public,
                &employment_public,
                &request,
            )
            .unwrap();

        verify_benchmark_presentation(
            BenchmarkProofScenario::
                B4CompoundWithoutEquality,
            &b4,
            &education_public,
            &employment_public,
            &request,
        )
        .unwrap();

        assert!(
            create_benchmark_presentation(
                BenchmarkProofScenario::
                    B5FinalCompound,
                &education,
                &employment,
                &education_public,
                &employment_public,
                &request,
            )
            .is_err()
        );
    }

    #[test]
    fn full_disclosure_baseline_verifies_same_semantic_policy() {
        let (
            education_public,
            employment_public,
            education,
            employment,
        ) = credentials(true);

        let request = request();

        let payload =
            create_full_disclosure_baseline(
                &education,
                &employment,
                &education_public,
                &employment_public,
                &request,
            )
            .unwrap();

        verify_full_disclosure_baseline(
            &payload,
            &education_public,
            &employment_public,
            &request,
        )
        .unwrap();
    }

    #[test]
    fn B6_contains_exactly_degree_name_as_disclosure() {
        let (
            education_public,
            employment_public,
            education,
            employment,
        ) = credentials(true);

        let request = request();

        let encoded =
            create_benchmark_presentation(
                BenchmarkProofScenario::
                    B6FinalCompoundDisclosedDegree,
                &education,
                &employment,
                &education_public,
                &employment_public,
                &request,
            )
            .unwrap();

        let schema =
            compile_benchmark_schema(
                BenchmarkProofScenario::
                    B6FinalCompoundDisclosedDegree,
                &education_public,
                &employment_public,
                &request,
            )
            .unwrap();

        let presentation =
            decode_benchmark_presentation(
                &encoded,
                &schema,
            )
            .unwrap();

        let education_disclosures =
            presentation
                .disclosed_messages
                .get(SIG_EDUCATION)
                .unwrap();

        assert_eq!(
            education_disclosures.len(),
            1,
        );

        assert!(
            education_disclosures
                .contains_key("degree_name")
        );
    }
}
```

One small issue in the test above: `HolderLinkSecret` currently derives `Clone`, so this works with your current implementation. Your current source confirms the wrapper is `#[derive(Clone)]`. 

---

# 4. Update `crates/crypto-adapter/src/lib.rs`

Use this complete file:

```rust
//! isolated integration boundary around the pinned anonymous credential backend
//!
//! no application crate imports credx or blsful directly. this crate translates
//! frozen project semantics into backend schemas, issuance operations and proof
//! structures.

#![forbid(unsafe_code)]

#[cfg(not(target_pointer_width = "64"))]
compile_error!("pp-did-zkp crypto adapter requires a 64-bit rust target");

mod backend_schema;
mod benchmark;
mod blind_issuance;
mod errors;
mod issuer;
mod issuer_public;
mod presentation;
mod statement_compiler;

pub use benchmark::{
    BenchmarkProofScenario,
    FULL_DISCLOSURE_BASELINE_VERSION,
    create_benchmark_presentation,
    create_full_disclosure_baseline,
    verify_benchmark_presentation,
    verify_full_disclosure_baseline,
};

pub use blind_issuance::{
    BbsCredential, BlindRequestContinuation, HolderLinkSecret,
    PreparedBlindRequest, blind_issue_education,
    blind_issue_employment, finalize_blind_credential,
    prepare_education_blind_request, prepare_employment_blind_request,
};

pub use errors::CryptoAdapterError;

pub use issuer::{
    BbsIssuerSecretState, ISSUER_STATE_PLAINTEXT_VERSION,
    bootstrap_education_issuer, bootstrap_employment_issuer,
};

pub use issuer_public::BbsIssuerPublic;

pub use statement_compiler::{
    CompiledPresentationSchema,
    compile_presentation_schema,
};

pub use presentation::{
    DecodedPresentation, create_compound_presentation,
    decode_presentation_bounded,
    verify_decoded_presentation,
};
```

---

# 5. Expose safe wallet KDF metadata

The evaluation specification requires wallet unlock/KDF latency and environment information. The current wallet uses Argon2id with 65,536 KiB memory, three iterations, parallelism four, and a 32-byte output. 

Replace `crates/wallet-core/src/kdf.rs` with:

```rust
use argon2::{
    Algorithm, Argon2, Params, Version,
};

use rand_core::{
    OsRng, RngCore,
};

use zeroize::Zeroizing;

use crate::{
    VaultMetadata, WalletError,
};

pub(crate) const KDF_ALGORITHM:
    &str = "ARGON2ID-V1";

pub(crate) const KDF_SALT_BYTES:
    usize = 16;

pub(crate) const VAULT_KEY_BYTES:
    usize = 32;

/// RFC 9106 second recommended profile retained by
/// the frozen project design.
pub(crate) const KDF_MEMORY_KIB:
    u32 = 65_536;

pub(crate) const KDF_ITERATIONS:
    u32 = 3;

pub(crate) const KDF_PARALLELISM:
    u32 = 4;

pub(crate) const KDF_OUTPUT_BYTES:
    u32 = 32;

#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
)]
pub struct WalletKdfParameters {
    pub algorithm: &'static str,

    pub salt_bytes: usize,

    pub memory_kib: u32,

    pub iterations: u32,

    pub parallelism: u32,

    pub output_bytes: u32,
}

pub fn wallet_kdf_parameters(
) -> WalletKdfParameters {
    WalletKdfParameters {
        algorithm: KDF_ALGORITHM,

        salt_bytes: KDF_SALT_BYTES,

        memory_kib: KDF_MEMORY_KIB,

        iterations: KDF_ITERATIONS,

        parallelism: KDF_PARALLELISM,

        output_bytes: KDF_OUTPUT_BYTES,
    }
}

pub(crate) struct VaultKey(
    Zeroizing<[u8; VAULT_KEY_BYTES]>,
);

impl VaultKey {
    pub(crate) fn as_bytes(
        &self,
    ) -> &[u8; VAULT_KEY_BYTES] {
        &self.0
    }
}

pub(crate) fn generate_salt(
) -> [u8; KDF_SALT_BYTES] {
    let mut salt =
        [0_u8; KDF_SALT_BYTES];

    OsRng.fill_bytes(&mut salt);

    salt
}

pub(crate) fn validate_kdf_metadata(
    metadata: &VaultMetadata,
) -> Result<(), WalletError> {
    if metadata.kdf_memory_kib
        != KDF_MEMORY_KIB
        || metadata.kdf_iterations
            != KDF_ITERATIONS
        || metadata.kdf_parallelism
            != KDF_PARALLELISM
    {
        return Err(
            WalletError::
                UnsupportedKdfProfile,
        );
    }

    Ok(())
}

pub(crate) fn derive_vault_key(
    password: &str,
    salt: &[u8; KDF_SALT_BYTES],
    metadata: &VaultMetadata,
) -> Result<VaultKey, WalletError> {
    if password.is_empty() {
        return Err(
            WalletError::EmptyPassword,
        );
    }

    validate_kdf_metadata(metadata)?;

    let params =
        Params::new(
            metadata.kdf_memory_kib,
            metadata.kdf_iterations,
            metadata.kdf_parallelism,
            Some(VAULT_KEY_BYTES),
        )
        .map_err(|_| {
            WalletError::
                KeyDerivationFailed
        })?;

    let argon2 =
        Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            params,
        );

    let mut key =
        Zeroizing::new(
            [0_u8; VAULT_KEY_BYTES],
        );

    argon2
        .hash_password_into(
            password.as_bytes(),
            salt,
            &mut *key,
        )
        .map_err(|_| {
            WalletError::
                KeyDerivationFailed
        })?;

    Ok(VaultKey(key))
}
```

Then in `crates/wallet-core/src/lib.rs`, change:

```rust
pub(crate) use kdf::{
    KDF_ALGORITHM, KDF_ITERATIONS, KDF_MEMORY_KIB, KDF_OUTPUT_BYTES, KDF_PARALLELISM,
    KDF_SALT_BYTES, VaultKey, derive_vault_key, generate_salt, validate_kdf_metadata,
};
```

to:

```rust
pub use kdf::{
    WalletKdfParameters,
    wallet_kdf_parameters,
};

pub(crate) use kdf::{
    KDF_ALGORITHM,
    KDF_ITERATIONS,
    KDF_MEMORY_KIB,
    KDF_OUTPUT_BYTES,
    KDF_PARALLELISM,
    KDF_SALT_BYTES,
    VaultKey,
    derive_vault_key,
    generate_salt,
    validate_kdf_metadata,
};
```

No secret data is exposed.

---

# 6. Create `crates/benchmark-core/Cargo.toml`

```toml
[package]
name = "benchmark-core"
version = "0.1.0"
edition.workspace = true
rust-version.workspace = true
license.workspace = true

[dependencies]
axum.workspace = true
clap.workspace = true
credential-profiles = { path = "../credential-profiles" }
crypto-adapter = { path = "../crypto-adapter" }
did-resolver = { path = "../did-resolver" }
domain-model = { path = "../domain-model" }
protocol = { path = "../protocol" }
serde.workspace = true
serde_json.workspace = true
sha2.workspace = true
thiserror.workspace = true
tokio.workspace = true
wallet-core = { path = "../wallet-core" }
```

There is deliberately no `credx` dependency here. Your M7 ownership test will continue to enforce that. 

---

# 7. Create `crates/benchmark-core/src/error.rs`

```rust
use std::{
    io,
    path::PathBuf,
};

use crypto_adapter::CryptoAdapterError;
use did_resolver::DidResolverError;
use protocol::ProtocolError;
use thiserror::Error;
use wallet_core::WalletError;

#[derive(Debug, Error)]
pub enum BenchmarkError {
    #[error(
        "Milestone-8 final benchmarks must run using a release build"
    )]
    ReleaseBuildRequired,

    #[error(
        "benchmark configuration is invalid: {0}"
    )]
    InvalidConfiguration(String),

    #[error(
        "benchmark output directory already exists: {}",
        .0.display()
    )]
    OutputDirectoryExists(PathBuf),

    #[error(
        "benchmark fixture construction failed: {0}"
    )]
    Fixture(&'static str),

    #[error(
        "system command failed: {0}"
    )]
    CommandFailed(&'static str),

    #[error(transparent)]
    Crypto(
        #[from]
        CryptoAdapterError,
    ),

    #[error(transparent)]
    Did(
        #[from]
        DidResolverError,
    ),

    #[error(transparent)]
    Wallet(
        #[from]
        WalletError,
    ),

    #[error(transparent)]
    Protocol(
        #[from]
        ProtocolError,
    ),

    #[error(transparent)]
    Json(
        #[from]
        serde_json::Error,
    ),

    #[error(transparent)]
    Io(
        #[from]
        io::Error,
    ),
}
```

---

# 8. Create `crates/benchmark-core/src/metrics.rs`

```rust
use serde::Serialize;

#[derive(
    Clone,
    Debug,
    Serialize,
)]
pub struct DistributionSummary {
    pub count: usize,

    pub median: f64,

    pub p95: f64,

    pub minimum: f64,

    pub maximum: f64,

    pub standard_deviation: f64,
}

pub fn summarize_u64(
    samples: &[u64],
) -> DistributionSummary {
    assert!(
        !samples.is_empty(),
        "cannot summarize zero samples"
    );

    let mut sorted =
        samples
            .iter()
            .map(|value| *value as f64)
            .collect::<Vec<_>>();

    sorted.sort_by(f64::total_cmp);

    let count =
        sorted.len();

    let median =
        if count % 2 == 0 {
            let upper =
                count / 2;

            (
                sorted[upper - 1]
                    + sorted[upper]
            ) / 2.0
        } else {
            sorted[count / 2]
        };

    // Nearest-rank p95, matching the methodology
    // used by the archived Iteration-4 PoC.
    let p95_index =
        ((count as f64 * 0.95).ceil()
            as usize)
            .saturating_sub(1)
            .min(count - 1);

    let mean =
        sorted.iter().sum::<f64>()
            / count as f64;

    let variance =
        sorted
            .iter()
            .map(|value| {
                let difference =
                    *value - mean;

                difference * difference
            })
            .sum::<f64>()
            / count as f64;

    DistributionSummary {
        count,

        median,

        p95: sorted[p95_index],

        minimum: sorted[0],

        maximum: sorted[count - 1],

        standard_deviation:
            variance.sqrt(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_is_stable() {
        let summary =
            summarize_u64(
                &[1, 2, 3, 4, 5],
            );

        assert_eq!(
            summary.count,
            5,
        );

        assert_eq!(
            summary.median,
            3.0,
        );

        assert_eq!(
            summary.minimum,
            1.0,
        );

        assert_eq!(
            summary.maximum,
            5.0,
        );
    }
}
```

---

# 9. Create `crates/benchmark-core/src/rss.rs`

This measures process resident memory from `/proc/self/status` on Linux. Your validated benchmark environment is Linux/Arch, so this directly covers the final target machine. The old PoC environment was also the i7-13620H Arch system. 

```rust
use std::{
    fs,
    sync::{
        Arc,
        atomic::{
            AtomicBool,
            AtomicU64,
            Ordering,
        },
    },
    thread,
    time::{
        Duration,
        Instant,
    },
};

pub struct Measured<T> {
    pub value: T,

    pub elapsed_us: u64,

    pub rss_before_kib:
        Option<u64>,

    pub peak_rss_kib:
        Option<u64>,

    pub rss_delta_kib:
        Option<u64>,
}

pub fn measure_with_rss<T, F>(
    sample_interval: Duration,
    operation: F,
) -> Measured<T>
where
    F: FnOnce() -> T,
{
    let before =
        current_rss_kib();

    let stop =
        Arc::new(
            AtomicBool::new(false),
        );

    let peak =
        Arc::new(
            AtomicU64::new(
                before.unwrap_or(0),
            ),
        );

    let sampler =
        if cfg!(target_os = "linux")
            && before.is_some()
        {
            let stop =
                Arc::clone(&stop);

            let peak =
                Arc::clone(&peak);

            Some(
                thread::spawn(
                    move || {
                        while !stop.load(
                            Ordering::Relaxed,
                        ) {
                            if let Some(current) =
                                current_rss_kib()
                            {
                                peak.fetch_max(
                                    current,
                                    Ordering::Relaxed,
                                );
                            }

                            thread::sleep(
                                sample_interval,
                            );
                        }
                    },
                ),
            )
        } else {
            None
        };

    let started =
        Instant::now();

    let value =
        operation();

    let elapsed_us =
        duration_us(
            started.elapsed(),
        );

    if let Some(current) =
        current_rss_kib()
    {
        peak.fetch_max(
            current,
            Ordering::Relaxed,
        );
    }

    stop.store(
        true,
        Ordering::Relaxed,
    );

    if let Some(sampler) =
        sampler
    {
        let _ = sampler.join();
    }

    let peak =
        before.map(|_| {
            peak.load(
                Ordering::Relaxed,
            )
        });

    let rss_delta_kib =
        match (before, peak) {
            (
                Some(before),
                Some(peak),
            ) => Some(
                peak.saturating_sub(
                    before,
                ),
            ),

            _ => None,
        };

    Measured {
        value,

        elapsed_us,

        rss_before_kib:
            before,

        peak_rss_kib:
            peak,

        rss_delta_kib,
    }
}

pub fn current_rss_kib(
) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let contents =
            fs::read_to_string(
                "/proc/self/status",
            )
            .ok()?;

        for line in contents.lines() {
            let Some(value) =
                line.strip_prefix(
                    "VmRSS:",
                )
            else {
                continue;
            };

            let kib =
                value
                    .split_whitespace()
                    .next()?
                    .parse::<u64>()
                    .ok()?;

            return Some(kib);
        }

        None
    }

    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

pub fn duration_us(
    duration: Duration,
) -> u64 {
    u64::try_from(
        duration.as_micros(),
    )
    .unwrap_or(u64::MAX)
}
```

---

# 10. Create `crates/benchmark-core/src/environment.rs`

The technical specification explicitly requires CPU, core counts, RAM, OS/kernel, Rust/Cargo versions, Git SHA, pinned backend revision, Cargo.lock hash, build profile, and benchmark configuration. 

```rust
use std::{
    collections::BTreeSet,
    fs,
    path::Path,
    process::Command,
    time::{
        SystemTime,
        UNIX_EPOCH,
    },
};

use serde::Serialize;

use sha2::{
    Digest,
    Sha256,
};

use wallet_core::
    wallet_kdf_parameters;

use crate::{
    BenchmarkConfig,
    BenchmarkError,
};

#[derive(
    Clone,
    Debug,
    Serialize,
)]
pub struct BenchmarkEnvironment {
    pub manifest_version:
        String,

    pub captured_at_unix_seconds:
        u64,

    pub cpu_model:
        String,

    pub physical_cores:
        Option<usize>,

    pub logical_cores:
        usize,

    pub ram_kib:
        Option<u64>,

    pub os_kernel:
        String,

    pub rust_version:
        String,

    pub rust_version_verbose:
        String,

    pub cargo_version:
        String,

    pub project_git_sha:
        String,

    pub project_git_dirty:
        bool,

    pub backend_revision:
        String,

    pub cargo_lock_sha256:
        String,

    pub build_profile:
        String,

    pub proof_serialization:
        String,

    pub presentation_transport:
        String,

    pub core_revocation_status:
        String,

    pub b7_status:
        String,

    pub rss_measurement:
        String,

    pub wallet_kdf:
        WalletKdfEnvironment,

    pub configuration:
        BenchmarkConfigurationEnvironment,
}

#[derive(
    Clone,
    Debug,
    Serialize,
)]
pub struct WalletKdfEnvironment {
    pub algorithm: String,

    pub salt_bytes: usize,

    pub memory_kib: u32,

    pub iterations: u32,

    pub parallelism: u32,

    pub output_bytes: u32,
}

#[derive(
    Clone,
    Debug,
    Serialize,
)]
pub struct BenchmarkConfigurationEnvironment {
    pub warmups: usize,

    pub samples: usize,

    pub repeats: usize,

    pub rss_sample_interval_us:
        u64,

    pub reduced_sample_reason:
        Option<String>,

    pub external_did_web:
        Option<String>,
}

pub fn capture_environment(
    workspace_root: &Path,
    config: &BenchmarkConfig,
) -> Result<
    BenchmarkEnvironment,
    BenchmarkError,
> {
    let wallet_kdf =
        wallet_kdf_parameters();

    Ok(BenchmarkEnvironment {
        manifest_version:
            "PPDIDZKP-BENCHMARK-ENVIRONMENT-V1"
                .to_owned(),

        captured_at_unix_seconds:
            SystemTime::now()
                .duration_since(
                    UNIX_EPOCH,
                )
                .map_err(|_| {
                    BenchmarkError::Fixture(
                        "system clock is before UNIX epoch",
                    )
                })?
                .as_secs(),

        cpu_model:
            cpu_model(),

        physical_cores:
            physical_core_count(),

        logical_cores:
            std::thread::
                available_parallelism()
                .map(|value| value.get())
                .unwrap_or(1),

        ram_kib:
            total_ram_kib(),

        os_kernel:
            command_output(
                "uname",
                &[
                    "-s",
                    "-r",
                    "-m",
                    "-o",
                ],
            )
            .unwrap_or_else(|_| {
                std::env::consts::OS
                    .to_owned()
            }),

        rust_version:
            command_output(
                "rustc",
                &["-V"],
            )?,

        rust_version_verbose:
            command_output(
                "rustc",
                &["-Vv"],
            )?,

        cargo_version:
            command_output(
                "cargo",
                &["-V"],
            )?,

        project_git_sha:
            git_output(
                workspace_root,
                &[
                    "rev-parse",
                    "HEAD",
                ],
            )?,

        project_git_dirty:
            !git_output(
                workspace_root,
                &[
                    "status",
                    "--porcelain",
                ],
            )?
            .is_empty(),

        backend_revision:
            protocol::constants::
                CREDX_GIT_REVISION
                .to_owned(),

        cargo_lock_sha256:
            sha256_file(
                &workspace_root
                    .join("Cargo.lock"),
            )?,

        build_profile:
            "release".to_owned(),

        proof_serialization:
            "serde_bare".to_owned(),

        presentation_transport:
            "strict unpadded base64url over serde_bare"
                .to_owned(),

        core_revocation_status:
            protocol::constants::
                CORE_REVOCATION_STATUS
                .to_owned(),

        b7_status:
            "NOT_RUN_OPTIONAL_CORE_REVOCATION_NOT_IMPLEMENTED"
                .to_owned(),

        rss_measurement:
            if cfg!(target_os = "linux") {
                format!(
                    "/proc/self/status VmRSS sampled every {} us",
                    config.rss_sample_interval_us,
                )
            } else {
                "unsupported on this operating system"
                    .to_owned()
            },

        wallet_kdf:
            WalletKdfEnvironment {
                algorithm:
                    wallet_kdf
                        .algorithm
                        .to_owned(),

                salt_bytes:
                    wallet_kdf.salt_bytes,

                memory_kib:
                    wallet_kdf.memory_kib,

                iterations:
                    wallet_kdf.iterations,

                parallelism:
                    wallet_kdf.parallelism,

                output_bytes:
                    wallet_kdf.output_bytes,
            },

        configuration:
            BenchmarkConfigurationEnvironment {
                warmups:
                    config.warmups,

                samples:
                    config.samples,

                repeats:
                    config.repeats,

                rss_sample_interval_us:
                    config
                        .rss_sample_interval_us,

                reduced_sample_reason:
                    config
                        .reduced_sample_reason
                        .clone(),

                external_did_web:
                    config
                        .external_did_web
                        .clone(),
            },
    })
}

fn command_output(
    command: &'static str,
    args: &[&str],
) -> Result<String, BenchmarkError> {
    let output =
        Command::new(command)
            .args(args)
            .output()?;

    if !output.status.success() {
        return Err(
            BenchmarkError::
                CommandFailed(command),
        );
    }

    Ok(
        String::from_utf8_lossy(
            &output.stdout,
        )
        .trim()
        .to_owned(),
    )
}

fn git_output(
    workspace_root: &Path,
    args: &[&str],
) -> Result<String, BenchmarkError> {
    let output =
        Command::new("git")
            .arg("-C")
            .arg(workspace_root)
            .args(args)
            .output()?;

    if !output.status.success() {
        return Err(
            BenchmarkError::
                CommandFailed("git"),
        );
    }

    Ok(
        String::from_utf8_lossy(
            &output.stdout,
        )
        .trim()
        .to_owned(),
    )
}

fn sha256_file(
    path: &Path,
) -> Result<String, BenchmarkError> {
    let bytes =
        fs::read(path)?;

    let digest =
        Sha256::digest(bytes);

    Ok(
        digest
            .iter()
            .map(|byte| {
                format!("{byte:02x}")
            })
            .collect::<String>(),
    )
}

fn cpu_model() -> String {
    #[cfg(target_os = "linux")]
    {
        if let Ok(contents) =
            fs::read_to_string(
                "/proc/cpuinfo",
            )
        {
            for line in contents.lines() {
                if let Some(model) =
                    line.strip_prefix(
                        "model name",
                    )
                {
                    if let Some(
                        (_, model),
                    ) = model.split_once(':')
                    {
                        return model
                            .trim()
                            .to_owned();
                    }
                }
            }
        }
    }

    "unknown".to_owned()
}

fn physical_core_count(
) -> Option<usize> {
    #[cfg(target_os = "linux")]
    {
        let contents =
            fs::read_to_string(
                "/proc/cpuinfo",
            )
            .ok()?;

        let mut physical_id:
            Option<String> = None;

        let mut core_id:
            Option<String> = None;

        let mut cores =
            BTreeSet::new();

        for line in
            contents
                .lines()
                .chain(std::iter::once(""))
        {
            if line.is_empty() {
                if let (
                    Some(physical),
                    Some(core),
                ) = (
                    physical_id.take(),
                    core_id.take(),
                ) {
                    cores.insert(
                        (
                            physical,
                            core,
                        ),
                    );
                }

                continue;
            }

            if let Some(
                (_, value),
            ) = line
                .split_once(':')
            {
                if line.starts_with(
                    "physical id",
                ) {
                    physical_id =
                        Some(
                            value
                                .trim()
                                .to_owned(),
                        );
                }

                if line.starts_with(
                    "core id",
                ) {
                    core_id =
                        Some(
                            value
                                .trim()
                                .to_owned(),
                        );
                }
            }
        }

        if !cores.is_empty() {
            return Some(
                cores.len(),
            );
        }

        None
    }

    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn total_ram_kib(
) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let contents =
            fs::read_to_string(
                "/proc/meminfo",
            )
            .ok()?;

        for line in contents.lines() {
            let Some(value) =
                line.strip_prefix(
                    "MemTotal:",
                )
            else {
                continue;
            };

            return value
                .split_whitespace()
                .next()?
                .parse::<u64>()
                .ok();
        }

        None
    }

    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}
```

---

# 11. Create `crates/benchmark-core/src/baselines.rs`

```rust
use std::{
    path::PathBuf,
    time::{
        SystemTime,
        UNIX_EPOCH,
    },
};

use credential_profiles::{
    education::{
        self,
        EducationCredentialData,
    },
    employment_income::{
        self,
        EmploymentIncomeCredentialData,
    },
};

use crypto_adapter::{
    BbsCredential,
    BbsIssuerPublic,
    BenchmarkProofScenario,
    HolderLinkSecret,
    blind_issue_education,
    blind_issue_employment,
    bootstrap_education_issuer,
    bootstrap_employment_issuer,
    create_benchmark_presentation,
    create_full_disclosure_baseline,
    finalize_blind_credential,
    prepare_education_blind_request,
    prepare_employment_blind_request,
    verify_benchmark_presentation,
    verify_full_disclosure_baseline,
};

use domain_model::{
    Audience,
    CredentialProfileId,
    Did,
    EducationPolicyV1,
    EmploymentPolicyV1,
    IssuerDefinitionDigest,
    PolicyId,
    PolicyVersion,
    ProofProfileId,
    RequestId,
    RequestNonce,
    RequestVersion,
    VerificationPolicyV1,
    VerificationRequestV1,
    VerifierContextV1,
};

use sha2::{
    Digest,
    Sha256,
};

use crate::BenchmarkError;

#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
)]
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
    pub const ALL:
        [Self; 7] = [
        Self::B0,
        Self::B1,
        Self::B2,
        Self::B3,
        Self::B4,
        Self::B5,
        Self::B6,
    ];

    pub const fn id(
        self,
    ) -> &'static str {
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

    pub const fn label(
        self,
    ) -> &'static str {
        match self {
            Self::B0 =>
                "full disclosure",

            Self::B1 =>
                "education proof only",

            Self::B2 =>
                "employment proof only",

            Self::B3 =>
                "two independent proofs",

            Self::B4 =>
                "compound without equality",

            Self::B5 =>
                "final compound",

            Self::B6 =>
                "final compound with disclosed degree",
        }
    }

    pub const fn disclosed_count(
        self,
    ) -> usize {
        match self {
            Self::B0 =>
                education::CLAIM_COUNT
                    + employment_income::
                        CLAIM_COUNT,

            Self::B6 => 1,

            _ => 0,
        }
    }

    pub fn disclosed_names(
        self,
    ) -> String {
        match self {
            Self::B0 => {
                let mut names =
                    education::CLAIM_LABELS
                        .iter()
                        .map(|value| {
                            format!(
                                "education.{value}"
                            )
                        })
                        .collect::<Vec<_>>();

                names.extend(
                    employment_income::
                        CLAIM_LABELS
                        .iter()
                        .map(|value| {
                            format!(
                                "employment.{value}"
                            )
                        }),
                );

                names.join("|")
            }

            Self::B6 =>
                "education.degree_name"
                    .to_owned(),

            _ => String::new(),
        }
    }
}

pub struct CryptoFixture {
    pub education_public:
        BbsIssuerPublic,

    pub employment_public:
        BbsIssuerPublic,

    pub education:
        BbsCredential,

    pub employment:
        BbsCredential,
}

pub enum ScenarioArtifact {
    FullDisclosure(
        Vec<u8>,
    ),

    SingleProof(
        String,
    ),

    IndependentProofs {
        education: String,

        employment: String,
    },
}

impl ScenarioArtifact {
    pub fn wire_bytes(
        &self,
    ) -> usize {
        match self {
            Self::FullDisclosure(
                bytes,
            ) => bytes.len(),

            Self::SingleProof(
                encoded,
            ) => encoded.len(),

            Self::IndependentProofs {
                education,
                employment,
            } => {
                education.len()
                    + employment.len()
            }
        }
    }

    pub fn serialized_payload_bytes(
        &self,
    ) -> Result<
        usize,
        BenchmarkError,
    > {
        match self {
            Self::FullDisclosure(
                bytes,
            ) => Ok(bytes.len()),

            Self::SingleProof(
                encoded,
            ) => Ok(
                protocol::
                    decode_base64url_no_pad(
                        "benchmark.presentation",
                        encoded,
                    )?
                    .len(),
            ),

            Self::IndependentProofs {
                education,
                employment,
            } => Ok(
                protocol::
                    decode_base64url_no_pad(
                        "benchmark.presentation",
                        education,
                    )?
                    .len()
                    + protocol::
                        decode_base64url_no_pad(
                            "benchmark.presentation",
                            employment,
                        )?
                        .len(),
            ),
        }
    }
}

pub fn build_crypto_fixture(
    verification_day: i64,
    run: usize,
) -> Result<
    CryptoFixture,
    BenchmarkError,
> {
    let (
        education_public,
        mut education_issuer,
    ) =
        bootstrap_education_issuer()?;

    let (
        employment_public,
        mut employment_issuer,
    ) =
        bootstrap_employment_issuer()?;

    let holder_secret =
        HolderLinkSecret::generate();

    let prepared =
        prepare_education_blind_request(
            &education_public,
            &holder_secret,
        )?;

    let (
        blind_request,
        continuation,
    ) = prepared.into_parts();

    let response =
        blind_issue_education(
            &mut education_issuer,
            &blind_request,
            &revocation_id(
                "EDU0",
                run as u64,
            ),
            &EducationCredentialData {
                isced_level: 6,

                degree_name:
                    "B.Tech".to_owned(),

                field_of_study:
                    "Computer Engineering"
                        .to_owned(),

                graduation_day:
                    verification_day
                        - 400,

                valid_from_day:
                    verification_day
                        - 30,

                valid_until_day:
                    verification_day
                        + 365,
            },
        )?;

    let education =
        finalize_blind_credential(
            &response,
            continuation,
        )?;

    let prepared =
        prepare_employment_blind_request(
            &employment_public,
            &holder_secret,
        )?;

    let (
        blind_request,
        continuation,
    ) = prepared.into_parts();

    let response =
        blind_issue_employment(
            &mut employment_issuer,
            &blind_request,
            &revocation_id(
                "EMP0",
                run as u64,
            ),
            &EmploymentIncomeCredentialData {
                annual_income_inr:
                    1_200_000,

                employment_start_day:
                    verification_day
                        - 100,

                valid_from_day:
                    verification_day
                        - 30,

                valid_until_day:
                    verification_day
                        + 365,
            },
        )?;

    let employment =
        finalize_blind_credential(
            &response,
            continuation,
        )?;

    Ok(
        CryptoFixture {
            education_public,

            employment_public,

            education,

            employment,
        },
    )
}

pub fn make_request(
    run: usize,
    iteration: usize,
    verification_day: i64,
) -> Result<
    VerificationRequestV1,
    BenchmarkError,
> {
    let request_id =
        RequestId::new(
            format!(
                "benchmark-r{run}-i{iteration}"
            ),
        )
        .map_err(|_| {
            BenchmarkError::Fixture(
                "invalid benchmark request id",
            )
        })?;

    let nonce =
        deterministic_nonce(
            run,
            iteration,
        );

    let created_at =
        verification_day
            .checked_mul(86_400)
            .ok_or(
                BenchmarkError::Fixture(
                    "benchmark timestamp overflow",
                ),
            )?;

    Ok(
        VerificationRequestV1 {
            version:
                RequestVersion::new(
                    protocol::constants::
                        REQUEST_VERSION,
                )
                .map_err(|_| {
                    BenchmarkError::Fixture(
                        "invalid request version",
                    )
                })?,

            request_id,

            verifier:
                VerifierContextV1 {
                    did:
                        Did::new(
                            "did:web:benchmark-verifier.example",
                        )
                        .map_err(|_| {
                            BenchmarkError::Fixture(
                                "invalid benchmark verifier DID",
                            )
                        })?,

                    audience:
                        Audience::new(
                            "https://benchmark-verifier.example",
                        )
                        .map_err(|_| {
                            BenchmarkError::Fixture(
                                "invalid benchmark audience",
                            )
                        })?,
                },

            created_at,

            expires_at:
                created_at
                    + protocol::constants::
                        REQUEST_DEFAULT_LIFETIME_SECONDS,

            verification_day,

            nonce:
                RequestNonce::new(
                    protocol::
                        encode_request_nonce(
                            &nonce,
                        ),
                )
                .map_err(|_| {
                    BenchmarkError::Fixture(
                        "invalid benchmark nonce",
                    )
                })?,

            proof_profile:
                ProofProfileId::new(
                    protocol::constants::
                        PROOF_PROFILE,
                )
                .map_err(|_| {
                    BenchmarkError::Fixture(
                        "invalid benchmark proof profile",
                    )
                })?,

            policy:
                VerificationPolicyV1 {
                    policy_id:
                        PolicyId::new(
                            "employment-eligibility-v1",
                        )
                        .map_err(|_| {
                            BenchmarkError::Fixture(
                                "invalid benchmark policy id",
                            )
                        })?,

                    policy_version:
                        PolicyVersion::new(1),

                    education:
                        EducationPolicyV1 {
                            credential_profile:
                                CredentialProfileId::new(
                                    education::PROFILE_ID,
                                )
                                .map_err(|_| {
                                    BenchmarkError::Fixture(
                                        "invalid education profile",
                                    )
                                })?,

                            accepted_definition_digests:
                                vec![
                                    digest(0x11)?,
                                ],

                            minimum_isced_level:
                                protocol::constants::
                                    MINIMUM_ISCED_LEVEL,

                            maximum_isced_level:
                                protocol::constants::
                                    MAXIMUM_ISCED_LEVEL,
                        },

                    employment:
                        EmploymentPolicyV1 {
                            credential_profile:
                                CredentialProfileId::new(
                                    employment_income::
                                        PROFILE_ID,
                                )
                                .map_err(|_| {
                                    BenchmarkError::Fixture(
                                        "invalid employment profile",
                                    )
                                })?,

                            accepted_definition_digests:
                                vec![
                                    digest(0x22)?,
                                ],

                            minimum_annual_income_inr:
                                protocol::constants::
                                    DEFAULT_MINIMUM_ANNUAL_INCOME_INR,
                        },

                    require_same_holder_binding:
                        true,

                    require_current_validity:
                        true,
                },
        },
    )
}

pub fn create_scenario_artifact(
    scenario: BenchmarkScenario,
    fixture: &CryptoFixture,
    request: &VerificationRequestV1,
) -> Result<
    ScenarioArtifact,
    BenchmarkError,
> {
    match scenario {
        BenchmarkScenario::B0 => Ok(
            ScenarioArtifact::
                FullDisclosure(
                    create_full_disclosure_baseline(
                        &fixture.education,
                        &fixture.employment,
                        &fixture.education_public,
                        &fixture.employment_public,
                        request,
                    )?,
                ),
        ),

        BenchmarkScenario::B1 => Ok(
            ScenarioArtifact::
                SingleProof(
                    create_benchmark_presentation(
                        BenchmarkProofScenario::
                            B1EducationOnly,
                        &fixture.education,
                        &fixture.employment,
                        &fixture.education_public,
                        &fixture.employment_public,
                        request,
                    )?,
                ),
        ),

        BenchmarkScenario::B2 => Ok(
            ScenarioArtifact::
                SingleProof(
                    create_benchmark_presentation(
                        BenchmarkProofScenario::
                            B2EmploymentOnly,
                        &fixture.education,
                        &fixture.employment,
                        &fixture.education_public,
                        &fixture.employment_public,
                        request,
                    )?,
                ),
        ),

        BenchmarkScenario::B3 => {
            let education =
                create_benchmark_presentation(
                    BenchmarkProofScenario::
                        B1EducationOnly,
                    &fixture.education,
                    &fixture.employment,
                    &fixture.education_public,
                    &fixture.employment_public,
                    request,
                )?;

            let employment =
                create_benchmark_presentation(
                    BenchmarkProofScenario::
                        B2EmploymentOnly,
                    &fixture.education,
                    &fixture.employment,
                    &fixture.education_public,
                    &fixture.employment_public,
                    request,
                )?;

            Ok(
                ScenarioArtifact::
                    IndependentProofs {
                        education,

                        employment,
                    },
            )
        }

        BenchmarkScenario::B4 => Ok(
            ScenarioArtifact::
                SingleProof(
                    create_benchmark_presentation(
                        BenchmarkProofScenario::
                            B4CompoundWithoutEquality,
                        &fixture.education,
                        &fixture.employment,
                        &fixture.education_public,
                        &fixture.employment_public,
                        request,
                    )?,
                ),
        ),

        BenchmarkScenario::B5 => Ok(
            ScenarioArtifact::
                SingleProof(
                    create_benchmark_presentation(
                        BenchmarkProofScenario::
                            B5FinalCompound,
                        &fixture.education,
                        &fixture.employment,
                        &fixture.education_public,
                        &fixture.employment_public,
                        request,
                    )?,
                ),
        ),

        BenchmarkScenario::B6 => Ok(
            ScenarioArtifact::
                SingleProof(
                    create_benchmark_presentation(
                        BenchmarkProofScenario::
                            B6FinalCompoundDisclosedDegree,
                        &fixture.education,
                        &fixture.employment,
                        &fixture.education_public,
                        &fixture.employment_public,
                        request,
                    )?,
                ),
        ),
    }
}

pub fn verify_scenario_artifact(
    scenario: BenchmarkScenario,
    artifact: &ScenarioArtifact,
    fixture: &CryptoFixture,
    request: &VerificationRequestV1,
) -> Result<(), BenchmarkError> {
    match (
        scenario,
        artifact,
    ) {
        (
            BenchmarkScenario::B0,
            ScenarioArtifact::
                FullDisclosure(payload),
        ) => {
            verify_full_disclosure_baseline(
                payload,
                &fixture.education_public,
                &fixture.employment_public,
                request,
            )?;
        }

        (
            BenchmarkScenario::B1,
            ScenarioArtifact::
                SingleProof(payload),
        ) => {
            verify_benchmark_presentation(
                BenchmarkProofScenario::
                    B1EducationOnly,
                payload,
                &fixture.education_public,
                &fixture.employment_public,
                request,
            )?;
        }

        (
            BenchmarkScenario::B2,
            ScenarioArtifact::
                SingleProof(payload),
        ) => {
            verify_benchmark_presentation(
                BenchmarkProofScenario::
                    B2EmploymentOnly,
                payload,
                &fixture.education_public,
                &fixture.employment_public,
                request,
            )?;
        }

        (
            BenchmarkScenario::B3,
            ScenarioArtifact::
                IndependentProofs {
                    education,
                    employment,
                },
        ) => {
            verify_benchmark_presentation(
                BenchmarkProofScenario::
                    B1EducationOnly,
                education,
                &fixture.education_public,
                &fixture.employment_public,
                request,
            )?;

            verify_benchmark_presentation(
                BenchmarkProofScenario::
                    B2EmploymentOnly,
                employment,
                &fixture.education_public,
                &fixture.employment_public,
                request,
            )?;
        }

        (
            BenchmarkScenario::B4,
            ScenarioArtifact::
                SingleProof(payload),
        ) => {
            verify_benchmark_presentation(
                BenchmarkProofScenario::
                    B4CompoundWithoutEquality,
                payload,
                &fixture.education_public,
                &fixture.employment_public,
                request,
            )?;
        }

        (
            BenchmarkScenario::B5,
            ScenarioArtifact::
                SingleProof(payload),
        ) => {
            verify_benchmark_presentation(
                BenchmarkProofScenario::
                    B5FinalCompound,
                payload,
                &fixture.education_public,
                &fixture.employment_public,
                request,
            )?;
        }

        (
            BenchmarkScenario::B6,
            ScenarioArtifact::
                SingleProof(payload),
        ) => {
            verify_benchmark_presentation(
                BenchmarkProofScenario::
                    B6FinalCompoundDisclosedDegree,
                payload,
                &fixture.education_public,
                &fixture.employment_public,
                request,
            )?;
        }

        _ => {
            return Err(
                BenchmarkError::Fixture(
                    "scenario artifact type mismatch",
                ),
            );
        }
    }

    Ok(())
}

fn digest(
    byte: u8,
) -> Result<
    IssuerDefinitionDigest,
    BenchmarkError,
> {
    IssuerDefinitionDigest::new(
        protocol::
            encode_issuer_definition_digest(
                &[byte; 32],
            ),
    )
    .map_err(|_| {
        BenchmarkError::Fixture(
            "invalid fixture definition digest",
        )
    })
}

fn deterministic_nonce(
    run: usize,
    iteration: usize,
) -> [u8; 32] {
    let mut hasher =
        Sha256::new();

    hasher.update(
        b"PPDIDZKP-M8-BENCHMARK-NONCE-V1\0",
    );

    hasher.update(
        run.to_be_bytes(),
    );

    hasher.update(
        iteration.to_be_bytes(),
    );

    hasher.finalize().into()
}

pub fn revocation_id(
    prefix: &str,
    counter: u64,
) -> String {
    format!(
        "{prefix}{counter:012}"
    )
}

pub struct TempDirectory {
    path: PathBuf,
}

impl TempDirectory {
    pub fn new(
        label: &str,
    ) -> Result<Self, BenchmarkError> {
        let now =
            SystemTime::now()
                .duration_since(
                    UNIX_EPOCH,
                )
                .map_err(|_| {
                    BenchmarkError::Fixture(
                        "system clock is before UNIX epoch",
                    )
                })?
                .as_nanos();

        let path =
            std::env::temp_dir()
                .join(
                    format!(
                        "ppdidzkp-m8-{label}-{}-{now}",
                        std::process::id(),
                    ),
                );

        std::fs::create_dir_all(
            &path,
        )?;

        Ok(Self { path })
    }

    pub fn path(
        &self,
    ) -> &std::path::Path {
        &self.path
    }
}

impl Drop for TempDirectory {
    fn drop(&mut self) {
        let _ =
            std::fs::remove_dir_all(
                &self.path,
            );
    }
}
```

---

# 12. Create `crates/benchmark-core/src/output.rs`

The frozen architecture specifies raw CSV plus a JSON environment manifest and lists fields including scenario, iteration, Rust version, project SHA, backend revision, CPU, prove/verify latency, wire bytes, RSS, DID resolution, wallet decryption, end-to-end latency and success. 

```rust
use std::{
    fs::{
        self,
        File,
    },
    io::{
        BufWriter,
        Write,
    },
    path::{
        Path,
        PathBuf,
    },
};

use serde::Serialize;

use crate::{
    BenchmarkEnvironment,
    BenchmarkError,
    DistributionSummary,
};

#[derive(Clone, Debug)]
pub struct ScenarioSample {
    pub scenario: String,

    pub run: usize,

    pub iteration: usize,

    pub prove_us: u64,

    pub verify_us: u64,

    pub wire_bytes: usize,

    pub serialized_payload_bytes:
        usize,

    pub prove_peak_rss_kib:
        Option<u64>,

    pub verify_peak_rss_kib:
        Option<u64>,

    pub prove_rss_delta_kib:
        Option<u64>,

    pub verify_rss_delta_kib:
        Option<u64>,

    pub end_to_end_us: u64,

    pub attributes_disclosed:
        usize,

    pub disclosed_attributes:
        String,

    pub success: bool,
}

#[derive(Clone, Debug)]
pub struct IssuanceSample {
    pub profile: String,

    pub run: usize,

    pub iteration: usize,

    pub blind_request_us: u64,

    pub blind_sign_us: u64,

    pub finalize_us: u64,

    pub success: bool,
}

#[derive(Clone, Debug)]
pub struct DidResolutionSample {
    pub target: String,

    pub cache_state: String,

    pub run: usize,

    pub iteration: usize,

    pub latency_us: u64,

    pub success: bool,
}

#[derive(Clone, Debug)]
pub struct WalletUnlockSample {
    pub run: usize,

    pub iteration: usize,

    pub unlock_us: u64,

    pub success: bool,
}

#[derive(Debug, Serialize)]
pub struct ScenarioSummary {
    pub scenario: String,

    pub label: String,

    pub disclosed_attributes:
        String,

    pub attributes_disclosed:
        usize,

    pub prove_us:
        DistributionSummary,

    pub verify_us:
        DistributionSummary,

    pub end_to_end_us:
        DistributionSummary,

    pub wire_bytes:
        DistributionSummary,

    pub serialized_payload_bytes:
        DistributionSummary,

    pub prove_peak_rss_kib:
        Option<DistributionSummary>,

    pub verify_peak_rss_kib:
        Option<DistributionSummary>,
}

#[derive(Debug, Serialize)]
pub struct IssuanceSummary {
    pub profile: String,

    pub blind_request_us:
        DistributionSummary,

    pub blind_sign_us:
        DistributionSummary,

    pub finalize_us:
        DistributionSummary,
}

#[derive(Debug, Serialize)]
pub struct DidResolutionSummary {
    pub target: String,

    pub cache_state: String,

    pub latency_us:
        DistributionSummary,
}

#[derive(Debug, Serialize)]
pub struct BenchmarkSummary {
    pub version: String,

    pub scenario_summaries:
        Vec<ScenarioSummary>,

    pub issuance_summaries:
        Vec<IssuanceSummary>,

    pub did_resolution_summaries:
        Vec<DidResolutionSummary>,

    pub wallet_unlock_us:
        DistributionSummary,

    pub b7_status: String,
}

pub struct RawOutput {
    scenario:
        BufWriter<File>,

    issuance:
        BufWriter<File>,

    did:
        BufWriter<File>,

    wallet:
        BufWriter<File>,

    output_dir:
        PathBuf,
}

impl RawOutput {
    pub fn create(
        output_dir: &Path,
    ) -> Result<Self, BenchmarkError> {
        if output_dir.exists() {
            return Err(
                BenchmarkError::
                    OutputDirectoryExists(
                        output_dir
                            .to_path_buf(),
                    ),
            );
        }

        fs::create_dir_all(
            output_dir,
        )?;

        let mut scenario =
            BufWriter::new(
                File::create(
                    output_dir.join(
                        "scenario_samples.csv",
                    ),
                )?,
            );

        let mut issuance =
            BufWriter::new(
                File::create(
                    output_dir.join(
                        "issuance_samples.csv",
                    ),
                )?,
            );

        let mut did =
            BufWriter::new(
                File::create(
                    output_dir.join(
                        "did_resolution_samples.csv",
                    ),
                )?,
            );

        let mut wallet =
            BufWriter::new(
                File::create(
                    output_dir.join(
                        "wallet_unlock_samples.csv",
                    ),
                )?,
            );

        writeln!(
            scenario,
            "scenario,run,iteration,rust_version,project_git_sha,backend_revision,cpu_model,prove_us,verify_us,wire_bytes,serialized_payload_bytes,peak_rss_kib,prove_peak_rss_kib,verify_peak_rss_kib,prove_rss_delta_kib,verify_rss_delta_kib,issuer_resolution_us,wallet_decrypt_us,end_to_end_us,attributes_disclosed,disclosed_attributes,success"
        )?;

        writeln!(
            issuance,
            "profile,run,iteration,blind_request_us,blind_sign_us,finalize_us,success"
        )?;

        writeln!(
            did,
            "target,cache_state,run,iteration,latency_us,success"
        )?;

        writeln!(
            wallet,
            "run,iteration,unlock_us,success"
        )?;

        Ok(Self {
            scenario,
            issuance,
            did,
            wallet,
            output_dir:
                output_dir
                    .to_path_buf(),
        })
    }

    pub fn write_environment(
        &self,
        environment:
            &BenchmarkEnvironment,
    ) -> Result<(), BenchmarkError> {
        write_json(
            &self
                .output_dir
                .join(
                    "environment.json",
                ),
            environment,
        )
    }

    pub fn scenario(
        &mut self,
        sample: &ScenarioSample,
        environment:
            &BenchmarkEnvironment,
    ) -> Result<(), BenchmarkError> {
        let peak =
            max_optional(
                sample
                    .prove_peak_rss_kib,
                sample
                    .verify_peak_rss_kib,
            );

        writeln!(
            self.scenario,
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},,,{},{},{},{}",
            csv(&sample.scenario),
            sample.run,
            sample.iteration,
            csv(&environment.rust_version),
            csv(&environment.project_git_sha),
            csv(&environment.backend_revision),
            csv(&environment.cpu_model),
            sample.prove_us,
            sample.verify_us,
            sample.wire_bytes,
            sample.serialized_payload_bytes,
            optional(peak),
            optional(sample.prove_peak_rss_kib),
            optional(sample.verify_peak_rss_kib),
            optional(sample.prove_rss_delta_kib),
            optional(sample.verify_rss_delta_kib),
            sample.end_to_end_us,
            sample.attributes_disclosed,
            csv(&sample.disclosed_attributes),
            sample.success,
        )?;

        self.scenario.flush()?;

        Ok(())
    }

    pub fn issuance(
        &mut self,
        sample: &IssuanceSample,
    ) -> Result<(), BenchmarkError> {
        writeln!(
            self.issuance,
            "{},{},{},{},{},{},{}",
            csv(&sample.profile),
            sample.run,
            sample.iteration,
            sample.blind_request_us,
            sample.blind_sign_us,
            sample.finalize_us,
            sample.success,
        )?;

        self.issuance.flush()?;

        Ok(())
    }

    pub fn did(
        &mut self,
        sample: &DidResolutionSample,
    ) -> Result<(), BenchmarkError> {
        writeln!(
            self.did,
            "{},{},{},{},{},{}",
            csv(&sample.target),
            csv(&sample.cache_state),
            sample.run,
            sample.iteration,
            sample.latency_us,
            sample.success,
        )?;

        self.did.flush()?;

        Ok(())
    }

    pub fn wallet(
        &mut self,
        sample: &WalletUnlockSample,
    ) -> Result<(), BenchmarkError> {
        writeln!(
            self.wallet,
            "{},{},{},{}",
            sample.run,
            sample.iteration,
            sample.unlock_us,
            sample.success,
        )?;

        self.wallet.flush()?;

        Ok(())
    }

    pub fn write_summary(
        &self,
        summary: &BenchmarkSummary,
    ) -> Result<(), BenchmarkError> {
        write_json(
            &self
                .output_dir
                .join("summary.json"),
            summary,
        )
    }
}

fn write_json<T: Serialize>(
    path: &Path,
    value: &T,
) -> Result<(), BenchmarkError> {
    let encoded =
        serde_json::to_vec_pretty(
            value,
        )?;

    fs::write(
        path,
        encoded,
    )?;

    Ok(())
}

fn optional(
    value: Option<u64>,
) -> String {
    value
        .map(|value| {
            value.to_string()
        })
        .unwrap_or_default()
}

fn max_optional(
    first: Option<u64>,
    second: Option<u64>,
) -> Option<u64> {
    match (
        first,
        second,
    ) {
        (
            Some(first),
            Some(second),
        ) => Some(
            first.max(second),
        ),

        (
            Some(value),
            None,
        )
        | (
            None,
            Some(value),
        ) => Some(value),

        (
            None,
            None,
        ) => None,
    }
}

fn csv(
    value: &str,
) -> String {
    if value.contains(',')
        || value.contains('"')
        || value.contains('\n')
        || value.contains('\r')
    {
        format!(
            "\"{}\"",
            value.replace(
                '"',
                "\"\"",
            ),
        )
    } else {
        value.to_owned()
    }
}
```

Notice that `issuer_resolution_us` and `wallet_decrypt_us` are deliberately blank in scenario rows. They are benchmarked separately because the frozen architecture explicitly separates DID/network performance from proof verification. 

---

# 13. Create `crates/benchmark-core/src/did_benchmark.rs`

```rust
use std::{
    sync::Arc,
    time::Instant,
};

use axum::{
    Json,
    Router,
    extract::State,
    routing::get,
};

use did_resolver::{
    DidDocument,
    DidWebResolver,
    DidWebResolverConfig,
    PublicKeyJwk,
    VerificationMethod,
    VerificationRelationshipEntry,
};

use domain_model::{
    Did,
    VerificationMethodId,
};

use tokio::{
    net::TcpListener,
    task::JoinHandle,
};

use crate::{
    BenchmarkConfig,
    BenchmarkError,
    DidResolutionSample,
    RawOutput,
    rss::duration_us,
};

struct LocalDidServer {
    did: Did,

    task: JoinHandle<()>,
}

impl Drop for LocalDidServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub async fn benchmark_did_resolution(
    config: &BenchmarkConfig,
    output: &mut RawOutput,
    samples: &mut Vec<
        DidResolutionSample,
    >,
) -> Result<(), BenchmarkError> {
    let server =
        start_local_did_server()
            .await?;

    for run in 0..config.repeats {
        benchmark_target(
            "local",
            &server.did,
            DidWebResolverConfig::
                local_test(),
            run,
            config,
            output,
            samples,
        )
        .await?;
    }

    if let Some(value) =
        &config.external_did_web
    {
        let did =
            Did::new(value.clone())
                .map_err(|_| {
                    BenchmarkError::Fixture(
                        "external did:web identifier is invalid",
                    )
                })?;

        for run in 0..config.repeats {
            benchmark_target(
                "external",
                &did,
                DidWebResolverConfig::
                    default(),
                run,
                config,
                output,
                samples,
            )
            .await?;
        }
    }

    Ok(())
}

async fn benchmark_target(
    target: &str,
    did: &Did,
    resolver_config:
        DidWebResolverConfig,
    run: usize,
    config: &BenchmarkConfig,
    output: &mut RawOutput,
    samples: &mut Vec<
        DidResolutionSample,
    >,
) -> Result<(), BenchmarkError> {
    for _ in 0..config.warmups {
        let resolver =
            DidWebResolver::new(
                resolver_config.clone(),
            );

        resolver
            .resolve(did)
            .await?;
    }

    for iteration in 0..config.samples {
        let resolver =
            DidWebResolver::new(
                resolver_config.clone(),
            );

        let started =
            Instant::now();

        resolver
            .resolve(did)
            .await?;

        let sample =
            DidResolutionSample {
                target:
                    target.to_owned(),

                cache_state:
                    "cold".to_owned(),

                run,

                iteration,

                latency_us:
                    duration_us(
                        started.elapsed(),
                    ),

                success: true,
            };

        output.did(&sample)?;

        samples.push(sample);
    }

    let resolver =
        DidWebResolver::new(
            resolver_config,
        );

    // Prime the resolver cache before measuring
    // the warm path.
    resolver
        .resolve(did)
        .await?;

    for _ in 0..config.warmups {
        resolver
            .resolve(did)
            .await?;
    }

    for iteration in 0..config.samples {
        let started =
            Instant::now();

        resolver
            .resolve(did)
            .await?;

        let sample =
            DidResolutionSample {
                target:
                    target.to_owned(),

                cache_state:
                    "warm".to_owned(),

                run,

                iteration,

                latency_us:
                    duration_us(
                        started.elapsed(),
                    ),

                success: true,
            };

        output.did(&sample)?;

        samples.push(sample);
    }

    Ok(())
}

async fn start_local_did_server(
) -> Result<
    LocalDidServer,
    BenchmarkError,
> {
    let listener =
        TcpListener::bind(
            "127.0.0.1:0",
        )
        .await?;

    let address =
        listener.local_addr()?;

    let did =
        Did::new(
            format!(
                "did:web:127.0.0.1%3A{}",
                address.port(),
            ),
        )
        .map_err(|_| {
            BenchmarkError::Fixture(
                "failed to construct local benchmark DID",
            )
        })?;

    let method =
        VerificationMethodId::new(
            format!(
                "{}#benchmark-key",
                did.as_str(),
            ),
        )
        .map_err(|_| {
            BenchmarkError::Fixture(
                "failed to construct local benchmark verification method",
            )
        })?;

    let document =
        DidDocument {
            id: did.clone(),

            verification_method:
                vec![
                    VerificationMethod {
                        id:
                            method.clone(),

                        method_type:
                            "JsonWebKey2020"
                                .to_owned(),

                        controller:
                            did.clone(),

                        public_key_jwk:
                            PublicKeyJwk {
                                kty:
                                    "OKP".to_owned(),

                                crv:
                                    "Ed25519".to_owned(),

                                x:
                                    protocol::
                                        encode_base64url_no_pad(
                                            &[0x42; 32],
                                        ),
                            },
                    },
                ],

            authentication:
                vec![
                    VerificationRelationshipEntry::
                        Reference(
                            method
                                .as_str()
                                .to_owned(),
                        ),
                ],

            assertion_method:
                vec![],
        };

    document.validate()?;

    let app =
        Router::new()
            .route(
                "/.well-known/did.json",
                get(local_did_document),
            )
            .with_state(
                Arc::new(document),
            );

    let task =
        tokio::spawn(
            async move {
                let _ =
                    axum::serve(
                        listener,
                        app,
                    )
                    .await;
            },
        );

    Ok(
        LocalDidServer {
            did,

            task,
        },
    )
}

async fn local_did_document(
    State(document):
        State<Arc<DidDocument>>,
) -> Json<DidDocument> {
    Json(
        (*document).clone(),
    )
}
```

---

# 14. Create `crates/benchmark-core/src/runner.rs`

This is the main M8 runner.

```rust
use std::{
    collections::BTreeMap,
    path::{
        Path,
        PathBuf,
    },
    time::{
        Duration,
        Instant,
        SystemTime,
        UNIX_EPOCH,
    },
};

use credential_profiles::{
    education::EducationCredentialData,
    employment_income::EmploymentIncomeCredentialData,
};

use crypto_adapter::{
    BbsIssuerSecretState,
    HolderLinkSecret,
    blind_issue_education,
    blind_issue_employment,
    bootstrap_education_issuer,
    bootstrap_employment_issuer,
    finalize_blind_credential,
    prepare_education_blind_request,
    prepare_employment_blind_request,
};

use wallet_core::WalletCore;

use crate::{
    BenchmarkEnvironment,
    BenchmarkError,
    BenchmarkScenario,
    BenchmarkSummary,
    DidResolutionSample,
    DidResolutionSummary,
    DistributionSummary,
    IssuanceSample,
    IssuanceSummary,
    RawOutput,
    ScenarioSample,
    ScenarioSummary,
    WalletUnlockSample,
    baselines::{
        TempDirectory,
        build_crypto_fixture,
        create_scenario_artifact,
        make_request,
        revocation_id,
        verify_scenario_artifact,
    },
    capture_environment,
    did_benchmark::
        benchmark_did_resolution,
    metrics::summarize_u64,
    rss::{
        duration_us,
        measure_with_rss,
    },
};

const WALLET_BENCHMARK_PASSWORD:
    &str =
    "ppdidzkp-m8-wallet-benchmark-password";

#[derive(Clone, Debug)]
pub struct BenchmarkConfig {
    pub output_dir:
        PathBuf,

    pub warmups:
        usize,

    pub samples:
        usize,

    pub repeats:
        usize,

    pub rss_sample_interval_us:
        u64,

    pub reduced_sample_reason:
        Option<String>,

    pub external_did_web:
        Option<String>,
}

impl BenchmarkConfig {
    pub fn validate(
        &self,
    ) -> Result<(), BenchmarkError> {
        if self.warmups < 5 {
            return Err(
                BenchmarkError::
                    InvalidConfiguration(
                        "at least 5 warmups are required"
                            .to_owned(),
                    ),
            );
        }

        if self.samples == 0 {
            return Err(
                BenchmarkError::
                    InvalidConfiguration(
                        "sample count must be greater than zero"
                            .to_owned(),
                    ),
            );
        }

        if self.samples < 100
            && self
                .reduced_sample_reason
                .as_deref()
                .is_none_or(
                    |value| {
                        value.trim()
                            .is_empty()
                    },
                )
        {
            return Err(
                BenchmarkError::
                    InvalidConfiguration(
                        "fewer than 100 samples requires --reduced-sample-reason"
                            .to_owned(),
                    ),
            );
        }

        if self.repeats < 3 {
            return Err(
                BenchmarkError::
                    InvalidConfiguration(
                        "at least 3 complete benchmark repetitions are required"
                            .to_owned(),
                    ),
            );
        }

        if self.rss_sample_interval_us == 0 {
            return Err(
                BenchmarkError::
                    InvalidConfiguration(
                        "RSS sampling interval must be greater than zero"
                            .to_owned(),
                    ),
            );
        }

        Ok(())
    }
}

pub async fn run(
    config: BenchmarkConfig,
) -> Result<(), BenchmarkError> {
    config.validate()?;

    if cfg!(debug_assertions) {
        return Err(
            BenchmarkError::
                ReleaseBuildRequired,
        );
    }

    let workspace_root =
        workspace_root();

    let environment =
        capture_environment(
            &workspace_root,
            &config,
        )?;

    let mut output =
        RawOutput::create(
            &config.output_dir,
        )?;

    // Environment is committed before measurements so
    // even a partial benchmark run remains attributable.
    output.write_environment(
        &environment,
    )?;

    let verification_day =
        current_verification_day()?;

    let mut issuance_samples =
        Vec::new();

    benchmark_issuance(
        &config,
        verification_day,
        &mut output,
        &mut issuance_samples,
    )?;

    let mut wallet_samples =
        Vec::new();

    benchmark_wallet_unlock(
        &config,
        &mut output,
        &mut wallet_samples,
    )?;

    let mut did_samples =
        Vec::new();

    benchmark_did_resolution(
        &config,
        &mut output,
        &mut did_samples,
    )
    .await?;

    let mut scenario_samples =
        Vec::new();

    benchmark_scenarios(
        &config,
        &environment,
        verification_day,
        &mut output,
        &mut scenario_samples,
    )?;

    let summary =
        create_summary(
            &scenario_samples,
            &issuance_samples,
            &did_samples,
            &wallet_samples,
        );

    output.write_summary(
        &summary,
    )?;

    Ok(())
}

fn benchmark_scenarios(
    config: &BenchmarkConfig,
    environment: &BenchmarkEnvironment,
    verification_day: i64,
    output: &mut RawOutput,
    all_samples: &mut Vec<
        ScenarioSample,
    >,
) -> Result<(), BenchmarkError> {
    let rss_interval =
        Duration::from_micros(
            config
                .rss_sample_interval_us,
        );

    for run in 0..config.repeats {
        let fixture =
            build_crypto_fixture(
                verification_day,
                run,
            )?;

        for scenario in
            BenchmarkScenario::ALL
        {
            for warmup in
                0..config.warmups
            {
                let request =
                    make_request(
                        run,
                        usize::MAX
                            - warmup,
                        verification_day,
                    )?;

                let artifact =
                    create_scenario_artifact(
                        scenario,
                        &fixture,
                        &request,
                    )?;

                verify_scenario_artifact(
                    scenario,
                    &artifact,
                    &fixture,
                    &request,
                )?;
            }

            for iteration in
                0..config.samples
            {
                // The same request is used for the holder-side
                // construction and verifier-side verification.
                // Request setup itself is outside the timed region.
                let request =
                    make_request(
                        run,
                        iteration,
                        verification_day,
                    )?;

                let proving =
                    measure_with_rss(
                        rss_interval,
                        || {
                            create_scenario_artifact(
                                scenario,
                                &fixture,
                                &request,
                            )
                        },
                    );

                let artifact =
                    proving.value?;

                let wire_bytes =
                    artifact.wire_bytes();

                let serialized_payload_bytes =
                    artifact
                        .serialized_payload_bytes()?;

                let verifying =
                    measure_with_rss(
                        rss_interval,
                        || {
                            verify_scenario_artifact(
                                scenario,
                                &artifact,
                                &fixture,
                                &request,
                            )
                        },
                    );

                verifying.value?;

                // The in-process end-to-end comparison is the
                // measured holder artifact construction plus
                // verifier processing. DID network resolution and
                // wallet KDF are benchmarked separately, as required
                // by the frozen methodology.
                let end_to_end_us =
                    proving
                        .elapsed_us
                        .saturating_add(
                            verifying
                                .elapsed_us,
                        );

                let sample =
                    ScenarioSample {
                        scenario:
                            scenario
                                .id()
                                .to_owned(),

                        run,

                        iteration,

                        prove_us:
                            proving
                                .elapsed_us,

                        verify_us:
                            verifying
                                .elapsed_us,

                        wire_bytes,

                        serialized_payload_bytes,

                        prove_peak_rss_kib:
                            proving
                                .peak_rss_kib,

                        verify_peak_rss_kib:
                            verifying
                                .peak_rss_kib,

                        prove_rss_delta_kib:
                            proving
                                .rss_delta_kib,

                        verify_rss_delta_kib:
                            verifying
                                .rss_delta_kib,

                        end_to_end_us,

                        attributes_disclosed:
                            scenario
                                .disclosed_count(),

                        disclosed_attributes:
                            scenario
                                .disclosed_names(),

                        success: true,
                    };

                output.scenario(
                    &sample,
                    environment,
                )?;

                all_samples.push(sample);
            }
        }
    }

    Ok(())
}

fn benchmark_issuance(
    config: &BenchmarkConfig,
    verification_day: i64,
    output: &mut RawOutput,
    samples: &mut Vec<
        IssuanceSample,
    >,
) -> Result<(), BenchmarkError> {
    for run in 0..config.repeats {
        benchmark_education_issuance(
            config,
            verification_day,
            run,
            output,
            samples,
        )?;

        benchmark_employment_issuance(
            config,
            verification_day,
            run,
            output,
            samples,
        )?;
    }

    Ok(())
}

fn benchmark_education_issuance(
    config: &BenchmarkConfig,
    verification_day: i64,
    run: usize,
    output: &mut RawOutput,
    samples: &mut Vec<
        IssuanceSample,
    >,
) -> Result<(), BenchmarkError> {
    let (
        public,
        issuer,
    ) =
        bootstrap_education_issuer()?;

    let original_state =
        issuer.to_versioned_json()?;

    for warmup in 0..config.warmups {
        let mut issuer =
            BbsIssuerSecretState::
                from_versioned_json(
                    &original_state,
                    &public,
                )?;

        run_education_issuance_once(
            verification_day,
            run,
            usize::MAX - warmup,
            &public,
            &mut issuer,
        )?;
    }

    for iteration in 0..config.samples {
        // Restore the same initial issuer state outside
        // the measured region so every sample has the same
        // registry/state starting point.
        let mut issuer =
            BbsIssuerSecretState::
                from_versioned_json(
                    &original_state,
                    &public,
                )?;

        let sample =
            measure_education_issuance_once(
                verification_day,
                run,
                iteration,
                &public,
                &mut issuer,
            )?;

        output.issuance(
            &sample,
        )?;

        samples.push(sample);
    }

    Ok(())
}

fn benchmark_employment_issuance(
    config: &BenchmarkConfig,
    verification_day: i64,
    run: usize,
    output: &mut RawOutput,
    samples: &mut Vec<
        IssuanceSample,
    >,
) -> Result<(), BenchmarkError> {
    let (
        public,
        issuer,
    ) =
        bootstrap_employment_issuer()?;

    let original_state =
        issuer.to_versioned_json()?;

    for warmup in 0..config.warmups {
        let mut issuer =
            BbsIssuerSecretState::
                from_versioned_json(
                    &original_state,
                    &public,
                )?;

        run_employment_issuance_once(
            verification_day,
            run,
            usize::MAX - warmup,
            &public,
            &mut issuer,
        )?;
    }

    for iteration in 0..config.samples {
        let mut issuer =
            BbsIssuerSecretState::
                from_versioned_json(
                    &original_state,
                    &public,
                )?;

        let sample =
            measure_employment_issuance_once(
                verification_day,
                run,
                iteration,
                &public,
                &mut issuer,
            )?;

        output.issuance(
            &sample,
        )?;

        samples.push(sample);
    }

    Ok(())
}

fn run_education_issuance_once(
    verification_day: i64,
    run: usize,
    iteration: usize,
    public:
        &crypto_adapter::BbsIssuerPublic,
    issuer:
        &mut BbsIssuerSecretState,
) -> Result<(), BenchmarkError> {
    let holder =
        HolderLinkSecret::generate();

    let prepared =
        prepare_education_blind_request(
            public,
            &holder,
        )?;

    let (
        request,
        continuation,
    ) = prepared.into_parts();

    let response =
        blind_issue_education(
            issuer,
            &request,
            &revocation_id(
                "EDU1",
                sample_counter(
                    run,
                    iteration,
                ),
            ),
            &EducationCredentialData {
                isced_level: 6,

                degree_name:
                    "B.Tech".to_owned(),

                field_of_study:
                    "Computer Engineering"
                        .to_owned(),

                graduation_day:
                    verification_day
                        - 400,

                valid_from_day:
                    verification_day
                        - 30,

                valid_until_day:
                    verification_day
                        + 365,
            },
        )?;

    finalize_blind_credential(
        &response,
        continuation,
    )?;

    Ok(())
}

fn run_employment_issuance_once(
    verification_day: i64,
    run: usize,
    iteration: usize,
    public:
        &crypto_adapter::BbsIssuerPublic,
    issuer:
        &mut BbsIssuerSecretState,
) -> Result<(), BenchmarkError> {
    let holder =
        HolderLinkSecret::generate();

    let prepared =
        prepare_employment_blind_request(
            public,
            &holder,
        )?;

    let (
        request,
        continuation,
    ) = prepared.into_parts();

    let response =
        blind_issue_employment(
            issuer,
            &request,
            &revocation_id(
                "EMP1",
                sample_counter(
                    run,
                    iteration,
                ),
            ),
            &EmploymentIncomeCredentialData {
                annual_income_inr:
                    1_200_000,

                employment_start_day:
                    verification_day
                        - 100,

                valid_from_day:
                    verification_day
                        - 30,

                valid_until_day:
                    verification_day
                        + 365,
            },
        )?;

    finalize_blind_credential(
        &response,
        continuation,
    )?;

    Ok(())
}

fn measure_education_issuance_once(
    verification_day: i64,
    run: usize,
    iteration: usize,
    public:
        &crypto_adapter::BbsIssuerPublic,
    issuer:
        &mut BbsIssuerSecretState,
) -> Result<
    IssuanceSample,
    BenchmarkError,
> {
    let holder =
        HolderLinkSecret::generate();

    let started =
        Instant::now();

    let prepared =
        prepare_education_blind_request(
            public,
            &holder,
        )?;

    let blind_request_us =
        duration_us(
            started.elapsed(),
        );

    let (
        request,
        continuation,
    ) = prepared.into_parts();

    let started =
        Instant::now();

    let response =
        blind_issue_education(
            issuer,
            &request,
            &revocation_id(
                "EDU2",
                sample_counter(
                    run,
                    iteration,
                ),
            ),
            &EducationCredentialData {
                isced_level: 6,

                degree_name:
                    "B.Tech".to_owned(),

                field_of_study:
                    "Computer Engineering"
                        .to_owned(),

                graduation_day:
                    verification_day
                        - 400,

                valid_from_day:
                    verification_day
                        - 30,

                valid_until_day:
                    verification_day
                        + 365,
            },
        )?;

    let blind_sign_us =
        duration_us(
            started.elapsed(),
        );

    let started =
        Instant::now();

    finalize_blind_credential(
        &response,
        continuation,
    )?;

    let finalize_us =
        duration_us(
            started.elapsed(),
        );

    Ok(
        IssuanceSample {
            profile:
                credential_profiles::
                    education::
                    PROFILE_ID
                    .to_owned(),

            run,

            iteration,

            blind_request_us,

            blind_sign_us,

            finalize_us,

            success: true,
        },
    )
}

fn measure_employment_issuance_once(
    verification_day: i64,
    run: usize,
    iteration: usize,
    public:
        &crypto_adapter::BbsIssuerPublic,
    issuer:
        &mut BbsIssuerSecretState,
) -> Result<
    IssuanceSample,
    BenchmarkError,
> {
    let holder =
        HolderLinkSecret::generate();

    let started =
        Instant::now();

    let prepared =
        prepare_employment_blind_request(
            public,
            &holder,
        )?;

    let blind_request_us =
        duration_us(
            started.elapsed(),
        );

    let (
        request,
        continuation,
    ) = prepared.into_parts();

    let started =
        Instant::now();

    let response =
        blind_issue_employment(
            issuer,
            &request,
            &revocation_id(
                "EMP2",
                sample_counter(
                    run,
                    iteration,
                ),
            ),
            &EmploymentIncomeCredentialData {
                annual_income_inr:
                    1_200_000,

                employment_start_day:
                    verification_day
                        - 100,

                valid_from_day:
                    verification_day
                        - 30,

                valid_until_day:
                    verification_day
                        + 365,
            },
        )?;

    let blind_sign_us =
        duration_us(
            started.elapsed(),
        );

    let started =
        Instant::now();

    finalize_blind_credential(
        &response,
        continuation,
    )?;

    let finalize_us =
        duration_us(
            started.elapsed(),
        );

    Ok(
        IssuanceSample {
            profile:
                credential_profiles::
                    employment_income::
                    PROFILE_ID
                    .to_owned(),

            run,

            iteration,

            blind_request_us,

            blind_sign_us,

            finalize_us,

            success: true,
        },
    )
}

fn benchmark_wallet_unlock(
    config: &BenchmarkConfig,
    output: &mut RawOutput,
    samples: &mut Vec<
        WalletUnlockSample,
    >,
) -> Result<(), BenchmarkError> {
    for run in 0..config.repeats {
        let directory =
            TempDirectory::new(
                "wallet-unlock",
            )?;

        let database =
            directory
                .path()
                .join("wallet.db");

        let wallet =
            WalletCore::create(
                &database,
                WALLET_BENCHMARK_PASSWORD,
            )?;

        drop(wallet);

        for _ in 0..config.warmups {
            let mut wallet =
                WalletCore::open(
                    &database,
                )?;

            wallet.unlock(
                WALLET_BENCHMARK_PASSWORD,
            )?;
        }

        for iteration in 0..config.samples {
            // Opening SQLite itself is outside the timed region.
            // The metric measures the password KDF + authenticated
            // vault-key check performed by unlock().
            let mut wallet =
                WalletCore::open(
                    &database,
                )?;

            let started =
                Instant::now();

            wallet.unlock(
                WALLET_BENCHMARK_PASSWORD,
            )?;

            let unlock_us =
                duration_us(
                    started.elapsed(),
                );

            let sample =
                WalletUnlockSample {
                    run,

                    iteration,

                    unlock_us,

                    success: true,
                };

            output.wallet(
                &sample,
            )?;

            samples.push(sample);
        }
    }

    Ok(())
}

fn create_summary(
    scenarios: &[ScenarioSample],
    issuance: &[IssuanceSample],
    did: &[DidResolutionSample],
    wallet: &[WalletUnlockSample],
) -> BenchmarkSummary {
    let mut scenario_summaries =
        Vec::new();

    for scenario in
        BenchmarkScenario::ALL
    {
        let rows =
            scenarios
                .iter()
                .filter(|sample| {
                    sample.scenario
                        == scenario.id()
                })
                .collect::<Vec<_>>();

        let prove =
            rows.iter()
                .map(|sample| {
                    sample.prove_us
                })
                .collect::<Vec<_>>();

        let verify =
            rows.iter()
                .map(|sample| {
                    sample.verify_us
                })
                .collect::<Vec<_>>();

        let e2e =
            rows.iter()
                .map(|sample| {
                    sample.end_to_end_us
                })
                .collect::<Vec<_>>();

        let wire =
            rows.iter()
                .map(|sample| {
                    sample.wire_bytes
                        as u64
                })
                .collect::<Vec<_>>();

        let serialized =
            rows.iter()
                .map(|sample| {
                    sample
                        .serialized_payload_bytes
                        as u64
                })
                .collect::<Vec<_>>();

        let prove_rss =
            rows.iter()
                .filter_map(|sample| {
                    sample
                        .prove_peak_rss_kib
                })
                .collect::<Vec<_>>();

        let verify_rss =
            rows.iter()
                .filter_map(|sample| {
                    sample
                        .verify_peak_rss_kib
                })
                .collect::<Vec<_>>();

        scenario_summaries.push(
            ScenarioSummary {
                scenario:
                    scenario
                        .id()
                        .to_owned(),

                label:
                    scenario
                        .label()
                        .to_owned(),

                disclosed_attributes:
                    scenario
                        .disclosed_names(),

                attributes_disclosed:
                    scenario
                        .disclosed_count(),

                prove_us:
                    summarize_u64(
                        &prove,
                    ),

                verify_us:
                    summarize_u64(
                        &verify,
                    ),

                end_to_end_us:
                    summarize_u64(
                        &e2e,
                    ),

                wire_bytes:
                    summarize_u64(
                        &wire,
                    ),

                serialized_payload_bytes:
                    summarize_u64(
                        &serialized,
                    ),

                prove_peak_rss_kib:
                    summarize_optional(
                        &prove_rss,
                    ),

                verify_peak_rss_kib:
                    summarize_optional(
                        &verify_rss,
                    ),
            },
        );
    }

    let mut issuance_groups:
        BTreeMap<
            String,
            Vec<&IssuanceSample>,
        > = BTreeMap::new();

    for sample in issuance {
        issuance_groups
            .entry(
                sample.profile.clone(),
            )
            .or_default()
            .push(sample);
    }

    let issuance_summaries =
        issuance_groups
            .into_iter()
            .map(
                |(
                    profile,
                    rows,
                )| {
                    IssuanceSummary {
                        profile,

                        blind_request_us:
                            summarize_u64(
                                &rows.iter()
                                    .map(|row| {
                                        row.blind_request_us
                                    })
                                    .collect::<Vec<_>>(),
                            ),

                        blind_sign_us:
                            summarize_u64(
                                &rows.iter()
                                    .map(|row| {
                                        row.blind_sign_us
                                    })
                                    .collect::<Vec<_>>(),
                            ),

                        finalize_us:
                            summarize_u64(
                                &rows.iter()
                                    .map(|row| {
                                        row.finalize_us
                                    })
                                    .collect::<Vec<_>>(),
                            ),
                    }
                },
            )
            .collect();

    let mut did_groups:
        BTreeMap<
            (
                String,
                String,
            ),
            Vec<u64>,
        > = BTreeMap::new();

    for sample in did {
        did_groups
            .entry(
                (
                    sample.target.clone(),
                    sample.cache_state.clone(),
                ),
            )
            .or_default()
            .push(
                sample.latency_us,
            );
    }

    let did_resolution_summaries =
        did_groups
            .into_iter()
            .map(
                |(
                    (
                        target,
                        cache_state,
                    ),
                    values,
                )| {
                    DidResolutionSummary {
                        target,

                        cache_state,

                        latency_us:
                            summarize_u64(
                                &values,
                            ),
                    }
                },
            )
            .collect();

    let wallet_values =
        wallet
            .iter()
            .map(|sample| {
                sample.unlock_us
            })
            .collect::<Vec<_>>();

    BenchmarkSummary {
        version:
            "PPDIDZKP-BENCHMARK-SUMMARY-V1"
                .to_owned(),

        scenario_summaries,

        issuance_summaries,

        did_resolution_summaries,

        wallet_unlock_us:
            summarize_u64(
                &wallet_values,
            ),

        b7_status:
            "NOT_RUN_OPTIONAL_CORE_REVOCATION_NOT_IMPLEMENTED"
                .to_owned(),
    }
}

fn summarize_optional(
    values: &[u64],
) -> Option<
    DistributionSummary,
> {
    if values.is_empty() {
        None
    } else {
        Some(
            summarize_u64(values),
        )
    }
}

fn sample_counter(
    run: usize,
    iteration: usize,
) -> u64 {
    let run =
        u64::try_from(run)
            .unwrap_or(u64::MAX);

    let iteration =
        u64::try_from(iteration)
            .unwrap_or(u64::MAX);

    run.saturating_mul(
        1_000_000,
    )
    .saturating_add(
        iteration
            % 1_000_000,
    )
}

fn workspace_root(
) -> PathBuf {
    Path::new(
        env!("CARGO_MANIFEST_DIR"),
    )
    .parent()
    .expect(
        "benchmark-core must live under crates/",
    )
    .parent()
    .expect(
        "workspace root must contain crates/",
    )
    .to_path_buf()
}

fn current_verification_day(
) -> Result<i64, BenchmarkError> {
    let seconds =
        SystemTime::now()
            .duration_since(
                UNIX_EPOCH,
            )
            .map_err(|_| {
                BenchmarkError::Fixture(
                    "system clock is before UNIX epoch",
                )
            })?
            .as_secs();

    let seconds =
        i64::try_from(seconds)
            .map_err(|_| {
                BenchmarkError::Fixture(
                    "system clock cannot fit i64",
                )
            })?;

    Ok(
        seconds.div_euclid(
            86_400,
        ),
    )
}
```

---

# 15. Create `crates/benchmark-core/src/lib.rs`

```rust
#![forbid(unsafe_code)]

mod baselines;
mod did_benchmark;
mod environment;
mod error;
mod metrics;
mod output;
mod rss;
mod runner;

pub use baselines::{
    BenchmarkScenario,
    CryptoFixture,
    ScenarioArtifact,
};

pub use environment::{
    BenchmarkConfigurationEnvironment,
    BenchmarkEnvironment,
    WalletKdfEnvironment,
    capture_environment,
};

pub use error::
    BenchmarkError;

pub use metrics::{
    DistributionSummary,
    summarize_u64,
};

pub use output::{
    BenchmarkSummary,
    DidResolutionSample,
    DidResolutionSummary,
    IssuanceSample,
    IssuanceSummary,
    RawOutput,
    ScenarioSample,
    ScenarioSummary,
    WalletUnlockSample,
};

pub use runner::{
    BenchmarkConfig,
    run,
};
```

---

# 16. Create `crates/benchmark-core/src/main.rs`

```rust
use std::path::PathBuf;

use benchmark_core::{
    BenchmarkConfig,
    run,
};

use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "ppdidzkp-benchmark",
    about = "Milestone-8 reproducible PP-DID-ZKP benchmark runner"
)]
struct Cli {
    #[arg(long)]
    output_dir: PathBuf,

    #[arg(
        long,
        default_value_t = 5
    )]
    warmups: usize,

    #[arg(
        long,
        default_value_t = 100
    )]
    samples: usize,

    #[arg(
        long,
        default_value_t = 3
    )]
    repeats: usize,

    #[arg(
        long,
        default_value_t = 1_000
    )]
    rss_sample_interval_us: u64,

    /// Required when deliberately running fewer
    /// than the normal 100 measured operations.
    #[arg(long)]
    reduced_sample_reason:
        Option<String>,

    /// Optional real network did:web target.
    ///
    /// The deterministic loopback did:web benchmark
    /// always runs. When this argument is supplied,
    /// the runner additionally records real network
    /// cold and warm resolution measurements.
    #[arg(long)]
    external_did_web:
        Option<String>,
}

#[tokio::main]
async fn main() {
    let cli =
        Cli::parse();

    let config =
        BenchmarkConfig {
            output_dir:
                cli.output_dir,

            warmups:
                cli.warmups,

            samples:
                cli.samples,

            repeats:
                cli.repeats,

            rss_sample_interval_us:
                cli.rss_sample_interval_us,

            reduced_sample_reason:
                cli.reduced_sample_reason,

            external_did_web:
                cli.external_did_web,
        };

    if let Err(error) =
        run(config).await
    {
        eprintln!(
            "Milestone-8 benchmark failed: {error}"
        );

        std::process::exit(1);
    }
}
```

---

# 17. Create `docs/benchmark-methodology.md`

This matters because later, when we use these results in the paper, we need exact definitions for what each number means.

```markdown
# PP-DID-ZKP Milestone 8 Benchmark Methodology

## Scope

This benchmark evaluates the production PP-DID-ZKP implementation against the frozen B0-B6 comparison scenarios.

B7 is not executed in the mandatory core because revocation remains `NOT_CHECKED`. Revocation benchmarking belongs to the optional revocation milestone.

## Benchmark scenarios

### B0 - Full disclosure

Transfers the complete education and employment credential payloads.

The verifier directly validates both BBS signatures and evaluates:

- same holder-link-secret equality
- ISCED policy
- annual income policy
- education validity
- employment validity

No zero-knowledge presentation is created.

For the common `prove_us` column, B0 measures holder-side full-credential payload construction and serialization.

### B1 - Education proof only

Contains:

- education credential signature proof
- ISCED range proof
- education `valid_from_day` range proof
- education `valid_until_day` range proof

No employment credential and no cross-credential equality proof are included.

### B2 - Employment proof only

Contains:

- employment credential signature proof
- annual income range proof
- employment `valid_from_day` range proof
- employment `valid_until_day` range proof

No education credential and no cross-credential equality proof are included.

### B3 - Two independent private proofs

Creates B1 and B2 as two independent presentation objects.

Reported proving, verification, and transport costs are the combined cost of both presentations.

There is no cross-credential equality proof.

### B4 - Compound without equality

Contains both credential signature proofs and all six range relations in one presentation.

The hidden holder-link equality statement is intentionally absent.

The B4 to B5 difference therefore isolates the incremental cost of the cross-credential equality relation.

### B5 - Final compound

Uses the exact production relation and production `crypto-adapter` path.

Contains:

- two credential signature proofs
- one hidden holder-link equality proof
- six commitment/range pairs

This is the final mandatory project presentation.

### B6 - Final compound with degree disclosure

Uses the B5 semantic relation and additionally discloses `education.degree_name`.

The B5 to B6 difference measures the selective-disclosure delta.

## B7

B7 is optional.

The mandatory core reports:

`NOT_RUN_OPTIONAL_CORE_REVOCATION_NOT_IMPLEMENTED`

while:

`CORE_REVOCATION_STATUS = NOT_CHECKED`

No non-revocation result is fabricated.

## Measurement configuration

Final measurements use:

- release build
- at least 5 warmup operations
- normally 100 measured operations per scenario
- at least 3 complete benchmark repetitions

A run using fewer than 100 measured samples must supply a written `reduced_sample_reason`, which is stored in `environment.json`.

## Scenario timing

`prove_us` measures holder-side artifact construction.

For B1-B6 this is zero-knowledge presentation generation.

For B0 this is full credential payload serialization.

`verify_us` measures verifier-side processing of the already-produced artifact.

`end_to_end_us` is:

`prove_us + verify_us`

for the in-process comparative scenario.

DID network resolution and wallet unlock/KDF are intentionally measured separately so cryptographic computation is not conflated with network conditions or password-hardening configuration.

## Size metrics

`wire_bytes` measures the bytes transferred by the benchmark artifact.

For B0 this is the JSON full-disclosure payload size.

For B1, B2, B4, B5 and B6 this is the UTF-8 size of the strict unpadded base64url transport string.

For B3 it is the sum of its two transport strings.

`serialized_payload_bytes` measures the underlying serialized payload before base64url expansion.

For private proofs this is the Serde BARE presentation size.

This field is therefore directly comparable with the archived Iteration-4 Serde BARE result.

## Memory measurement

On Linux, resident process memory is sampled from:

`/proc/self/status -> VmRSS`

during proving and verification.

The default sampling interval is 1000 microseconds.

Both absolute peak RSS and the increase relative to the RSS immediately before an operation are recorded.

RSS sampling is operating-system/process-level measurement. It is not a cryptographic heap-allocation profiler.

## Issuance metrics

Both credential profiles measure:

- blind request creation
- issuer blind signing
- credential finalization

Issuer state is restored to the same initial state before every measured issuance operation so registry growth does not distort comparisons across samples.

## DID resolution metrics

A deterministic loopback `did:web` server is always benchmarked.

Cold measurements instantiate a fresh resolver for every resolution.

Warm measurements use a pre-populated resolver cache.

An optional real public `did:web` identifier may also be supplied through the benchmark CLI. Those network measurements are recorded separately from deterministic loopback measurements.

## Wallet unlock metric

The wallet database is created before measurement.

Each measured sample:

1. opens the vault in the locked state outside the timed region
2. starts the timer
3. performs `WalletCore::unlock`
4. stops the timer

The measured operation therefore captures the Argon2id KDF and authenticated key-check path rather than SQLite file-open latency.

## Raw evidence

The runner produces:

`environment.json`

`scenario_samples.csv`

`issuance_samples.csv`

`did_resolution_samples.csv`

`wallet_unlock_samples.csv`

`summary.json`

Raw CSV data is the primary benchmark evidence.

`summary.json` is derived from the raw samples.

Graphs and paper tables must be produced later from the saved raw data rather than being coupled to benchmark execution.

## Distribution statistics

For measured distributions the summary reports:

- sample count
- median
- p95 using nearest rank
- minimum
- maximum
- population standard deviation

## Environment capture

Every run records:

- CPU model
- physical core count where discoverable
- logical core count
- RAM
- OS/kernel
- Rust version
- verbose Rust toolchain information
- Cargo version
- project Git SHA
- whether the Git worktree was dirty
- pinned anonymous credential backend revision
- Cargo.lock SHA-256
- build profile
- benchmark parameters
- wallet KDF parameters
- presentation serialization
- core revocation status

## Interpretation rule

Milestone 8 defines no latency, memory, or proof-size pass threshold.

Measured results are research evidence.

The archived Iteration-4 measurements are historical reference data rather than success criteria for the production implementation.
```

That last rule is important because the architecture explicitly says no benchmark target should be invented before measurement. 

---

# 18. Create `scripts/run-milestone8.sh`

```bash
#!/usr/bin/env bash

set -euo pipefail

if [[ $# -gt 1 ]]; then
    echo "usage: $0 [output-directory]" >&2
    exit 2
fi

if [[ $# -eq 1 ]]; then
    OUTPUT_DIR="$1"
else
    TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
    OUTPUT_DIR="benchmark-results/milestone8/${TIMESTAMP}"
fi

echo "Running Milestone-8 preflight tests..."

cargo test \
    --workspace \
    --locked

cargo clippy \
    --workspace \
    --all-targets \
    --locked \
    -- \
    -D warnings

echo
echo "Running final Milestone-8 benchmark..."
echo "Output: ${OUTPUT_DIR}"
echo

cargo run \
    --release \
    --locked \
    -p benchmark-core \
    -- \
    --output-dir "${OUTPUT_DIR}" \
    --warmups 5 \
    --samples 100 \
    --repeats 3 \
    --rss-sample-interval-us 1000

echo
echo "Milestone-8 benchmark completed."
echo "Raw results:"
echo "  ${OUTPUT_DIR}/scenario_samples.csv"
echo "  ${OUTPUT_DIR}/issuance_samples.csv"
echo "  ${OUTPUT_DIR}/did_resolution_samples.csv"
echo "  ${OUTPUT_DIR}/wallet_unlock_samples.csv"
echo "  ${OUTPUT_DIR}/environment.json"
echo "  ${OUTPUT_DIR}/summary.json"
```

Make it executable:

```bash
chmod +x scripts/run-milestone8.sh
```

---

# 19. Important correction before compilation

There is one Rust issue in the test fixture from `benchmark.rs`: `HolderLinkSecret` is cloneable, which is fine. More importantly, ensure these two revocation IDs remain exactly 16 characters:

```rust
"EDU0000000000001"
"EMP0000000000001"
```

They are 16 characters each.

The generated benchmark IDs from:

```rust
revocation_id("EDU0", counter)
revocation_id("EMP0", counter)
```

are also 16 characters while the counter remains within 12 digits.

---

# 20. Build and test M8

Because a new local workspace crate was added, first allow Cargo to add `benchmark-core` to `Cargo.lock`:

```bash
cargo check -p benchmark-core
```

Inspect the lock diff. It should primarily add the local `benchmark-core` package/dependency entry. It must not update the pinned anonymous-credential Git revision.

Then:

```bash
cargo fmt --all
```

```bash
cargo test \
    -p crypto-adapter \
    --locked
```

```bash
cargo test \
    -p benchmark-core \
    --locked
```

```bash
cargo test \
    --workspace \
    --locked
```

```bash
cargo clippy \
    --workspace \
    --all-targets \
    --locked \
    -- \
    -D warnings
```

The pinned revision must still be:

```text
691297a7f9ffcc1f51a5d30741086402d64544c9
```

Your root workspace currently pins exactly that revision. 

---

# 21. First benchmark smoke run

The final dataset requires the full methodology. During implementation, however, doing 100 × 3 immediately is wasteful.

The runner deliberately allows a reduced development run only when you explicitly document why:

```bash
cargo run \
    --release \
    --locked \
    -p benchmark-core \
    -- \
    --output-dir benchmark-results/m8-smoke \
    --warmups 5 \
    --samples 5 \
    --repeats 3 \
    --reduced-sample-reason "Implementation smoke test before final benchmark run"
```

This run is not the final paper dataset.

Delete or keep it separately. Do not mix its rows with the final 100-sample results.

---

# 22. Final benchmark run

After M8 code is committed and the worktree is clean:

```bash
./scripts/run-milestone8.sh
```

Or manually:

```bash
cargo run \
    --release \
    --locked \
    -p benchmark-core \
    -- \
    --output-dir benchmark-results/milestone8/final \
    --warmups 5 \
    --samples 100 \
    --repeats 3 \
    --rss-sample-interval-us 1000
```

For a real `did:web` network measurement as additional evidence:

```bash
cargo run \
    --release \
    --locked \
    -p benchmark-core \
    -- \
    --output-dir benchmark-results/milestone8/final-with-network-did \
    --warmups 5 \
    --samples 100 \
    --repeats 3 \
    --rss-sample-interval-us 1000 \
    --external-did-web "did:web:YOUR-DOMAIN"
```

The deterministic local DID test should remain in the dataset even when the external one is supplied, because it gives us a reproducible resolver baseline.

# What each comparison will tell us

The resulting dataset has a useful research structure. B0 versus B5 quantifies the cost of privacy relative to complete credential transfer. B1 and B2 show the cost of each credential independently. B3 versus B5 compares two separate private proofs with one compound proof. B4 versus B5 isolates the additional cost of hidden cross-credential equality, exactly as the project handbook intends. B5 versus B6 isolates the selective-disclosure delta. 

B5 is particularly important because it delegates directly to your existing production `create_compound_presentation`, `compile_presentation_schema`, bounded decoder, and verifier. This means the number we publish as the “final compound proof” cannot accidentally come from a benchmark-only approximation.

B0 also verifies actual BBS signatures before evaluating the policy. The pinned backend exposes direct signature verification over the original signed message scalars, so this is a genuine full-disclosure cryptographic baseline rather than merely deserializing JSON and trusting it. 

# M8 completion gate

I would consider Milestone 8 complete only when all of the following are true:

```text
M7 security suite
    PASS

cargo test --workspace --locked
    PASS

cargo clippy --workspace --all-targets --locked -- -D warnings
    PASS

B0
    full credentials transferred
    both BBS signatures checked
    same semantic policy evaluated

B1
    education-only proof measured

B2
    employment-only proof measured

B3
    B1 + B2 as separate presentations measured

B4
    two credentials + all ranges
    no holder equality

B5
    exact production compound relation

B6
    exact compound relation
    degree_name selectively disclosed

B7
    explicitly NOT RUN
    core revocation remains NOT_CHECKED

Issuance
    blind request creation measured
    blind signing measured
    credential finalization measured

DID
    cold resolution measured
    warm resolution measured

Wallet
    unlock/KDF measured

Memory
    proving peak RSS measured
    verification peak RSS measured

Evidence
    environment.json
    scenario_samples.csv
    issuance_samples.csv
    did_resolution_samples.csv
    wallet_unlock_samples.csv
    summary.json

Final methodology
    release build
    >= 5 warmups
    100 measured operations per scenario
    >= 3 complete repetitions

No artificial performance target
    satisfied
```

The historical Iteration-4 result of about 1019.844 ms median proving, 99.599 ms median verification and 7,982 Serde BARE bytes remains useful only as a reference point. The production benchmark is allowed to differ, provided the code revision, environment, dependency snapshot and methodology are captured, which this implementation does. 

One thing I would do before you start the expensive final `100 × 3` measurement: run the smoke configuration, push the complete M8 implementation, and then audit that commit once. The final benchmark should be generated from the audited, committed, clean tree so `environment.json` records `project_git_dirty: false`.