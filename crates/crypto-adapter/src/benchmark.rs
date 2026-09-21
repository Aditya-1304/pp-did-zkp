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
    knox::bbs::BbsScheme,
    presentation::{Presentation, PresentationCredential, PresentationProofs, PresentationSchema},
    statement::{
        CommitmentStatement, EqualityStatement, RangeStatement, SignatureStatement, Statements,
    },
};

use credential_profiles::{education, employment_income, indexes, validate_frozen_layout};

use domain_model::VerificationRequestV1;

use indexmap::{IndexMap, indexmap};

use protocol::{
    EQ_HOLDER_LINK_SECRET, RangeLogicalName, SIG_EDUCATION, SIG_EMPLOYMENT,
    decode_base64url_no_pad, decode_request_nonce, encode_base64url_no_pad, presentation_schema_id,
    range_blinder_generator_domain, range_message_generator_domain, validate_request_v1,
};

use protocol::constants::{MAX_PRESENTATION_BASE64URL_CHARS, MAX_PRESENTATION_DECODED_BYTES};

use crate::{
    BbsCredential, BbsIssuerPublic, CompiledPresentationSchema, CryptoAdapterError,
    backend_schema::{
        education_issuer_schema_matches, employment_issuer_schema_matches, to_backend_isize,
    },
    compile_presentation_schema, create_compound_presentation, decode_presentation_bounded,
    validate_request_profile_domains, verify_decoded_presentation,
};

pub const FULL_DISCLOSURE_BASELINE_VERSION: &str = "PPDIDZKP-BENCHMARK-FULL-DISCLOSURE-V1";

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
            Self::B6FinalCompoundDisclosedDegree => "final compound with disclosed degree",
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

    let schema = compile_benchmark_schema(scenario, education_public, employment_public, request)?;

    let nonce = decode_request_nonce(&request.nonce)?;

    let mut credentials: IndexMap<String, PresentationCredential<BbsScheme>> = IndexMap::new();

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
        let schema = compile_presentation_schema(education_public, employment_public, request)?;

        let decoded = decode_presentation_bounded(
            protocol::constants::PRESENTATION_ENVELOPE_VERSION,
            protocol::constants::PROOF_PROFILE,
            encoded,
            &schema,
        )?;

        return verify_decoded_presentation(&decoded, &schema, request);
    }

    let schema = compile_benchmark_schema(scenario, education_public, employment_public, request)?;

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

    serde_json::to_vec(&wire).map_err(|_| CryptoAdapterError::FullDisclosureSerializationFailed)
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

    if object.get("version").and_then(serde_json::Value::as_str)
        != Some(FULL_DISCLOSURE_BASELINE_VERSION)
    {
        return Err(CryptoAdapterError::FullDisclosureStructureInvalid);
    }

    let expected_request_digest = protocol::request_digest(request)?.to_base64url();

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

    let education = BbsCredential::from_json_value(education_value)
        .map_err(|_| CryptoAdapterError::FullDisclosureDeserializationFailed)?;

    let employment = BbsCredential::from_json_value(employment_value)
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
        return compile_presentation_schema(education_public, employment_public, request);
    }

    validate_benchmark_inputs(education_public, employment_public, request)?;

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

    let verification_day = to_backend_isize("verification_day", request.verification_day)?;

    let mut statements: Vec<Statements<BbsScheme>> = Vec::new();

    if scenario.uses_education() {
        let mut disclosed = BTreeSet::new();

        if scenario == BenchmarkProofScenario::B6FinalCompoundDisclosedDegree {
            disclosed.insert(education::CLAIM_LABELS[indexes::education::DEGREE_NAME].to_owned());
        }

        statements.push(
            SignatureStatement {
                disclosed,

                id: SIG_EDUCATION.to_owned(),

                issuer: education_public.as_backend().clone(),
            }
            .into(),
        );
    }

    if scenario.uses_employment() {
        statements.push(
            SignatureStatement {
                disclosed: BTreeSet::new(),

                id: SIG_EMPLOYMENT.to_owned(),

                issuer: employment_public.as_backend().clone(),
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

            logical_name: RangeLogicalName::EducationIscedLevel,

            lower: Some(education_min),

            upper: Some(education_max),
        },
        BenchmarkRangeSpec {
            signature_id: SIG_EMPLOYMENT,

            claim: indexes::employment_income::ANNUAL_INCOME_INR,

            logical_name: RangeLogicalName::EmploymentAnnualIncomeInr,

            lower: Some(minimum_income),

            upper: None,
        },
        BenchmarkRangeSpec {
            signature_id: SIG_EDUCATION,

            claim: indexes::education::VALID_FROM_DAY,

            logical_name: RangeLogicalName::EducationValidFromDay,

            lower: None,

            upper: Some(verification_day),
        },
        BenchmarkRangeSpec {
            signature_id: SIG_EDUCATION,

            claim: indexes::education::VALID_UNTIL_DAY,

            logical_name: RangeLogicalName::EducationValidUntilDay,

            lower: Some(verification_day),

            upper: None,
        },
        BenchmarkRangeSpec {
            signature_id: SIG_EMPLOYMENT,

            claim: indexes::employment_income::VALID_FROM_DAY,

            logical_name: RangeLogicalName::EmploymentValidFromDay,

            lower: None,

            upper: Some(verification_day),
        },
        BenchmarkRangeSpec {
            signature_id: SIG_EMPLOYMENT,

            claim: indexes::employment_income::VALID_UNTIL_DAY,

            logical_name: RangeLogicalName::EmploymentValidUntilDay,

            lower: Some(verification_day),

            upper: None,
        },
    ];

    for spec in ranges {
        let include = match scenario {
            BenchmarkProofScenario::B1EducationOnly => spec.signature_id == SIG_EDUCATION,

            BenchmarkProofScenario::B2EmploymentOnly => spec.signature_id == SIG_EMPLOYMENT,

            BenchmarkProofScenario::B4CompoundWithoutEquality
            | BenchmarkProofScenario::B6FinalCompoundDisclosedDegree => true,

            BenchmarkProofScenario::B5FinalCompound => {
                unreachable!("B5 is delegated to the production compiler")
            }
        };

        if include {
            let (commitment, range) = compile_benchmark_range_pair(spec);

            statements.push(commitment);

            statements.push(range);
        }
    }

    ensure_unique_statement_ids(&statements)?;

    let base_schema_id = presentation_schema_id(request)?;

    let schema_id = format!("{base_schema_id}:benchmark:{}", scenario.id(),);

    let inner = PresentationSchema::new_with_id(&statements, &schema_id);

    Ok(CompiledPresentationSchema { inner })
}

fn compile_benchmark_range_pair(
    spec: BenchmarkRangeSpec,
) -> (Statements<BbsScheme>, Statements<BbsScheme>) {
    let commitment_id = spec.logical_name.commitment_statement_id();

    let range_id = spec.logical_name.range_statement_id();

    let message_domain = range_message_generator_domain(spec.logical_name);

    let blinder_domain = range_blinder_generator_domain(spec.logical_name);

    let commitment = CommitmentStatement {
        id: commitment_id.to_owned(),

        reference_id: spec.signature_id.to_owned(),

        claim: spec.claim,

        message_generator: create_domain_proof_generator(message_domain.as_bytes()),

        blinder_generator: create_domain_proof_generator(blinder_domain.as_bytes()),
    };

    let range = RangeStatement {
        id: range_id.to_owned(),

        reference_id: commitment_id.to_owned(),

        signature_id: spec.signature_id.to_owned(),

        claim: spec.claim,

        lower: spec.lower,

        upper: spec.upper,
    };

    (commitment.into(), range.into())
}

fn validate_benchmark_inputs(
    education_public: &BbsIssuerPublic,
    employment_public: &BbsIssuerPublic,
    request: &VerificationRequestV1,
) -> Result<(), CryptoAdapterError> {
    validate_request_v1(request)?;
    validate_request_profile_domains(request)?;

    validate_frozen_layout().map_err(|_| CryptoAdapterError::ProfileLayoutInvariantViolation)?;

    if request.policy.education.credential_profile.as_str() != education::PROFILE_ID {
        return Err(CryptoAdapterError::UnsupportedCredentialProfile {
            slot: "education",

            expected: education::PROFILE_ID,

            found: request
                .policy
                .education
                .credential_profile
                .as_str()
                .to_owned(),
        });
    }

    if request.policy.employment.credential_profile.as_str() != employment_income::PROFILE_ID {
        return Err(CryptoAdapterError::UnsupportedCredentialProfile {
            slot: "employment",

            expected: employment_income::PROFILE_ID,

            found: request
                .policy
                .employment
                .credential_profile
                .as_str()
                .to_owned(),
        });
    }

    if !education_issuer_schema_matches(education_public.as_backend())? {
        return Err(CryptoAdapterError::IssuerSchemaMismatch {
            slot: "education",

            profile: education::PROFILE_ID,
        });
    }

    if !employment_issuer_schema_matches(employment_public.as_backend())? {
        return Err(CryptoAdapterError::IssuerSchemaMismatch {
            slot: "employment",

            profile: employment_income::PROFILE_ID,
        });
    }

    Ok(())
}

fn ensure_credential_issuer(
    credential: &BbsCredential,
    public: &BbsIssuerPublic,
) -> Result<(), CryptoAdapterError> {
    if !public.static_identity_matches_backend(&credential.inner.issuer)? {
        return Err(CryptoAdapterError::CredentialIssuerMismatch);
    }

    Ok(())
}

fn ensure_unique_statement_ids(
    statements: &[Statements<BbsScheme>],
) -> Result<(), CryptoAdapterError> {
    let mut ids = BTreeSet::new();

    for statement in statements {
        if !ids.insert(statement.id()) {
            return Err(CryptoAdapterError::StatementIdCollision);
        }
    }

    Ok(())
}

fn encode_presentation(
    presentation: &Presentation<BbsScheme>,
) -> Result<String, CryptoAdapterError> {
    let bytes = serde_bare::to_vec(presentation)
        .map_err(|_| CryptoAdapterError::PresentationSerializationFailed)?;

    if bytes.len() > MAX_PRESENTATION_DECODED_BYTES {
        return Err(CryptoAdapterError::PresentationTooLarge);
    }

    let encoded = encode_base64url_no_pad(&bytes);

    if encoded.len() > MAX_PRESENTATION_BASE64URL_CHARS {
        return Err(CryptoAdapterError::PresentationTooLarge);
    }

    Ok(encoded)
}

fn decode_benchmark_presentation(
    encoded: &str,
    schema: &CompiledPresentationSchema,
) -> Result<Presentation<BbsScheme>, CryptoAdapterError> {
    if encoded.len() > MAX_PRESENTATION_BASE64URL_CHARS {
        return Err(CryptoAdapterError::PresentationTooLarge);
    }

    let bytes = decode_base64url_no_pad("benchmark.presentation", encoded)
        .map_err(|_| CryptoAdapterError::PresentationDeserializationFailed)?;

    if bytes.len() > MAX_PRESENTATION_DECODED_BYTES {
        return Err(CryptoAdapterError::PresentationTooLarge);
    }

    let decoded = catch_unwind(AssertUnwindSafe(|| {
        let presentation = serde_bare::from_slice::<Presentation<BbsScheme>>(&bytes)
            .map_err(|_| CryptoAdapterError::PresentationDeserializationFailed)?;

        validate_benchmark_structure(&presentation, schema)?;

        Ok::<Presentation<BbsScheme>, CryptoAdapterError>(presentation)
    }));

    match decoded {
        Ok(Ok(presentation)) => Ok(presentation),

        Ok(Err(error)) => Err(error),

        Err(_) => Err(CryptoAdapterError::PresentationDeserializationFailed),
    }
}

fn validate_benchmark_structure(
    presentation: &Presentation<BbsScheme>,
    schema: &CompiledPresentationSchema,
) -> Result<(), CryptoAdapterError> {
    if presentation.proofs.len() != schema.inner.statements.len() {
        return Err(CryptoAdapterError::PresentationStructureInvalid);
    }

    let mut expected_disclosures: IndexMap<String, BTreeSet<String>> = IndexMap::new();

    for (id, statement) in &schema.inner.statements {
        let proof = presentation
            .proofs
            .get(id)
            .ok_or(CryptoAdapterError::PresentationStructureInvalid)?;

        if proof.id() != id || !proof_matches_statement(statement, proof) {
            return Err(CryptoAdapterError::PresentationStructureInvalid);
        }

        if let Statements::Signature(signature) = statement {
            expected_disclosures.insert(id.clone(), signature.disclosed.clone());
        }
    }

    if presentation.disclosed_messages.len() != expected_disclosures.len() {
        return Err(CryptoAdapterError::PresentationStructureInvalid);
    }

    for (signature_id, expected_labels) in expected_disclosures {
        let actual = presentation
            .disclosed_messages
            .get(&signature_id)
            .ok_or(CryptoAdapterError::PresentationStructureInvalid)?;

        let actual_labels: BTreeSet<String> = actual.keys().cloned().collect();

        if actual_labels != expected_labels {
            return Err(CryptoAdapterError::PresentationStructureInvalid);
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
        (Statements::Signature(_), PresentationProofs::Signature(_))
            | (Statements::Equality(_), PresentationProofs::Equality(_))
            | (Statements::Commitment(_), PresentationProofs::Commitment(_))
            | (Statements::Range(_), PresentationProofs::Range(_))
            | (Statements::Revocation(_), PresentationProofs::Revocation(_))
            | (
                Statements::VerifiableEncryption(_),
                PresentationProofs::VerifiableEncryption(_)
            )
            | (Statements::Membership(_), PresentationProofs::Membership(_))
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
    let messages = credential
        .inner
        .credential
        .claims
        .iter()
        .map(ClaimData::to_scalar)
        .collect::<Vec<_>>();

    if credential
        .inner
        .credential
        .signature
        .verify(&expected_public.as_backend().verifying_key, &messages)
        .into()
    {
        Ok(())
    } else {
        Err(CryptoAdapterError::FullDisclosureCryptoInvalid)
    }
}

fn evaluate_full_disclosure_policy(
    education: &BbsCredential,
    employment: &BbsCredential,
    request: &VerificationRequestV1,
) -> Result<(), CryptoAdapterError> {
    if education.inner.credential.claims.len() != education::CLAIM_COUNT
        || employment.inner.credential.claims.len() != employment_income::CLAIM_COUNT
    {
        return Err(CryptoAdapterError::FullDisclosureStructureInvalid);
    }

    let education_holder =
        &education.inner.credential.claims[indexes::education::HOLDER_LINK_SECRET];

    let employment_holder =
        &employment.inner.credential.claims[indexes::employment_income::HOLDER_LINK_SECRET];

    if education_holder.to_scalar() != employment_holder.to_scalar() {
        return Err(CryptoAdapterError::FullDisclosurePolicyUnsatisfied);
    }

    let isced_level = number_claim(education, indexes::education::ISCED_LEVEL)?;

    let education_valid_from = number_claim(education, indexes::education::VALID_FROM_DAY)?;

    let education_valid_until = number_claim(education, indexes::education::VALID_UNTIL_DAY)?;

    let income = number_claim(employment, indexes::employment_income::ANNUAL_INCOME_INR)?;

    let employment_valid_from =
        number_claim(employment, indexes::employment_income::VALID_FROM_DAY)?;

    let employment_valid_until =
        number_claim(employment, indexes::employment_income::VALID_UNTIL_DAY)?;

    let minimum_isced = to_backend_isize(
        "policy.education.minimum_isced_level",
        request.policy.education.minimum_isced_level,
    )?;

    let maximum_isced = to_backend_isize(
        "policy.education.maximum_isced_level",
        request.policy.education.maximum_isced_level,
    )?;

    let minimum_income = to_backend_isize(
        "policy.employment.minimum_annual_income_inr",
        request.policy.employment.minimum_annual_income_inr,
    )?;

    let verification_day = to_backend_isize("verification_day", request.verification_day)?;

    let satisfied = (minimum_isced..=maximum_isced).contains(&isced_level)
        && income >= minimum_income
        && education_valid_from <= verification_day
        && education_valid_until >= verification_day
        && employment_valid_from <= verification_day
        && employment_valid_until >= verification_day;

    if !satisfied {
        return Err(CryptoAdapterError::FullDisclosurePolicyUnsatisfied);
    }

    Ok(())
}

fn number_claim(credential: &BbsCredential, index: usize) -> Result<isize, CryptoAdapterError> {
    match credential.inner.credential.claims.get(index) {
        Some(ClaimData::Number(value)) => Ok(value.value),

        _ => Err(CryptoAdapterError::FullDisclosureStructureInvalid),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use credential_profiles::{
        education::EducationCredentialData, employment_income::EmploymentIncomeCredentialData,
    };

    use domain_model::{
        Audience, CredentialProfileId, Did, EducationPolicyV1, EmploymentPolicyV1,
        IssuerDefinitionDigest, PolicyId, PolicyVersion, ProofProfileId, RequestId, RequestNonce,
        RequestVersion, VerificationPolicyV1, VerifierContextV1,
    };

    use crate::{
        HolderLinkSecret, blind_issue_education, blind_issue_employment,
        bootstrap_education_issuer, bootstrap_employment_issuer, finalize_blind_credential,
        prepare_education_blind_request, prepare_employment_blind_request,
    };

    fn digest(value: u8) -> IssuerDefinitionDigest {
        IssuerDefinitionDigest::new(protocol::encode_issuer_definition_digest(&[value; 32]))
            .unwrap()
    }

    fn request() -> VerificationRequestV1 {
        VerificationRequestV1 {
            version: RequestVersion::new(protocol::constants::REQUEST_VERSION).unwrap(),

            request_id: RequestId::new("benchmark-adapter-test").unwrap(),

            verifier: VerifierContextV1 {
                did: Did::new("did:web:verifier.example").unwrap(),

                audience: Audience::new("https://verifier.example").unwrap(),
            },

            created_at: 1_800_000_000,

            expires_at: 1_800_000_300,

            verification_day: 20_833,

            nonce: RequestNonce::new(protocol::encode_request_nonce(&[0x55; 32])).unwrap(),

            proof_profile: ProofProfileId::new(protocol::constants::PROOF_PROFILE).unwrap(),

            policy: VerificationPolicyV1 {
                policy_id: PolicyId::new("employment-eligibility-v1").unwrap(),

                policy_version: PolicyVersion::new(1),

                education: EducationPolicyV1 {
                    credential_profile: CredentialProfileId::new(education::PROFILE_ID).unwrap(),

                    accepted_definition_digests: vec![digest(0x11)],

                    minimum_isced_level: 6,

                    maximum_isced_level: 8,
                },

                employment: EmploymentPolicyV1 {
                    credential_profile: CredentialProfileId::new(employment_income::PROFILE_ID)
                        .unwrap(),

                    accepted_definition_digests: vec![digest(0x22)],

                    minimum_annual_income_inr: 800_000,
                },

                require_same_holder_binding: true,

                require_current_validity: true,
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
        let (education_public, mut education_issuer) = bootstrap_education_issuer().unwrap();

        let (employment_public, mut employment_issuer) = bootstrap_employment_issuer().unwrap();

        let education_secret = HolderLinkSecret::generate();

        let employment_secret = if same_holder {
            education_secret.clone()
        } else {
            HolderLinkSecret::generate()
        };

        let prepared =
            prepare_education_blind_request(&education_public, &education_secret).unwrap();

        let (blind_request, continuation) = prepared.into_parts();

        let response = blind_issue_education(
            &mut education_issuer,
            &blind_request,
            "EDU0000000000001",
            &EducationCredentialData {
                isced_level: 6,

                degree_name: "B.Tech".to_owned(),

                field_of_study: "Computer Engineering".to_owned(),

                graduation_day: 20_500,

                valid_from_day: 20_700,

                valid_until_day: 21_000,
            },
        )
        .unwrap();

        let education = finalize_blind_credential(&response, continuation).unwrap();

        let prepared =
            prepare_employment_blind_request(&employment_public, &employment_secret).unwrap();

        let (blind_request, continuation) = prepared.into_parts();

        let response = blind_issue_employment(
            &mut employment_issuer,
            &blind_request,
            "EMP0000000000001",
            &EmploymentIncomeCredentialData {
                annual_income_inr: 1_200_000,

                employment_start_day: 20_600,

                valid_from_day: 20_700,

                valid_until_day: 21_000,
            },
        )
        .unwrap();

        let employment = finalize_blind_credential(&response, continuation).unwrap();

        (education_public, employment_public, education, employment)
    }

    #[test]
    fn all_mandatory_private_benchmark_relations_round_trip() {
        let (education_public, employment_public, education, employment) = credentials(true);

        let request = request();

        for scenario in [
            BenchmarkProofScenario::B1EducationOnly,
            BenchmarkProofScenario::B2EmploymentOnly,
            BenchmarkProofScenario::B4CompoundWithoutEquality,
            BenchmarkProofScenario::B5FinalCompound,
            BenchmarkProofScenario::B6FinalCompoundDisclosedDegree,
        ] {
            let presentation = create_benchmark_presentation(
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
    fn b4_isolates_cross_credential_equality_cost() {
        let (education_public, employment_public, education, employment) = credentials(false);

        let request = request();

        let b4 = create_benchmark_presentation(
            BenchmarkProofScenario::B4CompoundWithoutEquality,
            &education,
            &employment,
            &education_public,
            &employment_public,
            &request,
        )
        .unwrap();

        verify_benchmark_presentation(
            BenchmarkProofScenario::B4CompoundWithoutEquality,
            &b4,
            &education_public,
            &employment_public,
            &request,
        )
        .unwrap();

        assert!(
            create_benchmark_presentation(
                BenchmarkProofScenario::B5FinalCompound,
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
        let (education_public, employment_public, education, employment) = credentials(true);

        let request = request();

        let payload = create_full_disclosure_baseline(
            &education,
            &employment,
            &education_public,
            &employment_public,
            &request,
        )
        .unwrap();

        verify_full_disclosure_baseline(&payload, &education_public, &employment_public, &request)
            .unwrap();
    }

    #[test]
    fn b6_contains_exactly_degree_name_as_disclosure() {
        let (education_public, employment_public, education, employment) = credentials(true);

        let request = request();

        let encoded = create_benchmark_presentation(
            BenchmarkProofScenario::B6FinalCompoundDisclosedDegree,
            &education,
            &employment,
            &education_public,
            &employment_public,
            &request,
        )
        .unwrap();

        let schema = compile_benchmark_schema(
            BenchmarkProofScenario::B6FinalCompoundDisclosedDegree,
            &education_public,
            &employment_public,
            &request,
        )
        .unwrap();

        let presentation = decode_benchmark_presentation(&encoded, &schema).unwrap();

        let education_disclosures = presentation.disclosed_messages.get(SIG_EDUCATION).unwrap();

        assert_eq!(education_disclosures.len(), 1,);

        assert!(education_disclosures.contains_key("degree_name"));
    }
}
