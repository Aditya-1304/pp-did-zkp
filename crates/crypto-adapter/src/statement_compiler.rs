//! deterministic compiler for the mandatory compound v1 presentation schema
//!
//! this module translates one validated project request plus two frozen issuer
//! public snapshots into the exact credx statement graph proven by the holder
//! and reconstructed independently by the verifier.
//!
//! no statement id, generator domain, claim index or schema id is generated
//! randomly here. protocol strings come from `protocol`, claim indexes come
//! from `credential-profiles`, and issuer public material comes from an
//! authenticated frozen issuer definition.

use std::collections::BTreeSet;

use credx::{
    create_domain_proof_generator,
    knox::bbs::BbsScheme,
    presentation::PresentationSchema,
    statement::{
        CommitmentStatement, EqualityStatement, RangeStatement, SignatureStatement, Statements,
    },
};

use credential_profiles::{education, employment_income, indexes, validate_frozen_layout};

use domain_model::VerificationRequestV1;

use indexmap::indexmap;

use protocol::{
    CORE_STATEMENT_COUNT, EQ_HOLDER_LINK_SECRET, RangeLogicalName, SIG_EDUCATION, SIG_EMPLOYMENT,
    presentation_schema_id, range_blinder_generator_domain, range_message_generator_domain,
    validate_request_v1,
};

use crate::{
    BbsIssuerPublic, CryptoAdapterError,
    backend_schema::{
        education_issuer_schema_matches, employment_issuer_schema_matches, to_backend_isize,
    },
};

use sha2::{Digest, Sha256};

/// opaque compiled schema consumed later by presentation creation and verify.
///
/// backend types stay inside this crate. the wallet and verifier can inspect
/// stable ids for diagnostics but cannot construct or mutate raw credx
/// statements themselves.
#[derive(Clone, Debug)]
pub struct CompiledPresentationSchema {
    pub(crate) inner: PresentationSchema<BbsScheme>,
}

/// Checks request integers against the domains of the frozen credential profiles.
///
/// The protocol crate validates wire-level integer safety, while this adapter
/// owns the dependency boundary that can compare request values with the
/// credential profile limits used by the proof statements.
pub fn validate_request_profile_domains(
    request: &VerificationRequestV1,
) -> Result<(), CryptoAdapterError> {
    validate_request_integer_domain(
        "verification_day",
        request.verification_day,
        education::EPOCH_DAY_MIN,
        education::EPOCH_DAY_MAX,
    )?;
    validate_request_integer_domain(
        "verification_day",
        request.verification_day,
        employment_income::EPOCH_DAY_MIN,
        employment_income::EPOCH_DAY_MAX,
    )?;
    validate_request_integer_domain(
        "policy.employment.minimum_annual_income_inr",
        request.policy.employment.minimum_annual_income_inr,
        employment_income::ANNUAL_INCOME_INR_MIN,
        employment_income::ANNUAL_INCOME_INR_MAX,
    )
}

/// Returns one stable error when a request value cannot describe a credential
/// value supported by the corresponding frozen profile.
fn validate_request_integer_domain(
    field: &'static str,
    value: i64,
    minimum: i64,
    maximum: i64,
) -> Result<(), CryptoAdapterError> {
    if !(minimum..=maximum).contains(&value) {
        return Err(CryptoAdapterError::RequestValueOutsideProfileDomain {
            field,
            minimum,
            maximum,
            value,
        });
    }

    Ok(())
}

impl CompiledPresentationSchema {
    /// exact request-derived presentation schema identifier.
    pub fn id(&self) -> &str {
        &self.inner.id
    }

    /// number of statements contained in this compiled relation.
    pub fn statement_count(&self) -> usize {
        self.inner.statements.len()
    }

    /// ordered statement ids for tests, diagnostics and safe logging.
    pub fn statement_ids(&self) -> Vec<String> {
        self.inner.statements.keys().cloned().collect()
    }

    /// returns a deterministic implementation fingerprint of the full compiled schema.
    ///
    /// this is deliberately not a protocol identifier. it exists so independent
    /// holder/verifier processes can prove that the same request and issuer public
    /// material reconstruct the same complete backend statement graph.
    ///
    /// the hash covers the serialized presentation schema, including its request
    /// derived id, statement order, issuer public material, references, bounds and
    /// commitment generators.
    pub fn reconstruction_fingerprint(&self) -> Result<[u8; 32], CryptoAdapterError> {
        let bytes = serde_json::to_vec(&self.inner)
            .map_err(|_| CryptoAdapterError::CompiledSchemaSerializationFailed)?;

        Ok(Sha256::digest(bytes).into())
    }
}

/// compact description used while creating one commitment and range pair.
#[derive(Clone, Copy)]
struct RangeSpec {
    signature_id: &'static str,
    claim: usize,
    logical_name: RangeLogicalName,
    lower: Option<isize>,
    upper: Option<isize>,
}

/// compiles the exact mandatory v1 statement graph.
///
/// the caller supplies already authenticated issuer public objects, but this
/// function still validates their credential schema shape before claim indexes
/// become cryptographically meaningful.
///
/// issuer trust itself remains outside this adapter. this function proves under
/// whichever authenticated issuer public snapshots the verifier has already
/// selected through its trust pipeline.
pub fn compile_presentation_schema(
    education_public: &BbsIssuerPublic,
    employment_public: &BbsIssuerPublic,
    request: &VerificationRequestV1,
) -> Result<CompiledPresentationSchema, CryptoAdapterError> {
    validate_request_v1(request)?;
    validate_request_profile_domains(request)?;

    validate_frozen_layout().map_err(|_| CryptoAdapterError::ProfileLayoutInvariantViolation)?;

    ensure_profile(
        "education",
        request.policy.education.credential_profile.as_str(),
        education::PROFILE_ID,
    )?;

    ensure_profile(
        "employment",
        request.policy.employment.credential_profile.as_str(),
        employment_income::PROFILE_ID,
    )?;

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

    let education_signature = SignatureStatement {
        disclosed: BTreeSet::new(),
        id: SIG_EDUCATION.to_owned(),
        issuer: education_public.as_backend().clone(),
    };

    let employment_signature = SignatureStatement {
        disclosed: BTreeSet::new(),
        id: SIG_EMPLOYMENT.to_owned(),
        issuer: employment_public.as_backend().clone(),
    };

    let equality = EqualityStatement {
        id: EQ_HOLDER_LINK_SECRET.to_owned(),

        ref_id_claim_index: indexmap! {
            SIG_EDUCATION.to_owned()
                => indexes::education::HOLDER_LINK_SECRET,

            SIG_EMPLOYMENT.to_owned()
                => indexes::employment_income::HOLDER_LINK_SECRET,
        },
    };

    let mut statements: Vec<Statements<BbsScheme>> = vec![
        education_signature.into(),
        employment_signature.into(),
        equality.into(),
    ];

    // this order is copied from the validated iteration-4 relation.
    // it is kept explicit instead of sorting by string or deriving from maps.
    let ranges = [
        RangeSpec {
            signature_id: SIG_EDUCATION,
            claim: indexes::education::ISCED_LEVEL,
            logical_name: RangeLogicalName::EducationIscedLevel,
            lower: Some(education_min),
            upper: Some(education_max),
        },
        RangeSpec {
            signature_id: SIG_EMPLOYMENT,
            claim: indexes::employment_income::ANNUAL_INCOME_INR,
            logical_name: RangeLogicalName::EmploymentAnnualIncomeInr,
            lower: Some(minimum_income),
            upper: None,
        },
        RangeSpec {
            signature_id: SIG_EDUCATION,
            claim: indexes::education::VALID_FROM_DAY,
            logical_name: RangeLogicalName::EducationValidFromDay,
            lower: None,
            upper: Some(verification_day),
        },
        RangeSpec {
            signature_id: SIG_EDUCATION,
            claim: indexes::education::VALID_UNTIL_DAY,
            logical_name: RangeLogicalName::EducationValidUntilDay,
            lower: Some(verification_day),
            upper: None,
        },
        RangeSpec {
            signature_id: SIG_EMPLOYMENT,
            claim: indexes::employment_income::VALID_FROM_DAY,
            logical_name: RangeLogicalName::EmploymentValidFromDay,
            lower: None,
            upper: Some(verification_day),
        },
        RangeSpec {
            signature_id: SIG_EMPLOYMENT,
            claim: indexes::employment_income::VALID_UNTIL_DAY,
            logical_name: RangeLogicalName::EmploymentValidUntilDay,
            lower: Some(verification_day),
            upper: None,
        },
    ];

    for spec in ranges {
        let (commitment, range) = compile_range_pair(spec);

        statements.push(commitment);
        statements.push(range);
    }

    ensure_statement_shape(&statements)?;

    let schema_id = presentation_schema_id(request)?;

    let inner = PresentationSchema::new_with_id(&statements, &schema_id);

    Ok(CompiledPresentationSchema { inner })
}

/// creates the linked commitment and range statement for one hidden claim.
fn compile_range_pair(spec: RangeSpec) -> (Statements<BbsScheme>, Statements<BbsScheme>) {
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

/// prevents a request from selecting a profile whose indexes we do not know.
fn ensure_profile(
    slot: &'static str,
    actual: &str,
    expected: &'static str,
) -> Result<(), CryptoAdapterError> {
    if actual != expected {
        return Err(CryptoAdapterError::UnsupportedCredentialProfile {
            slot,
            expected,
            found: actual.to_owned(),
        });
    }

    Ok(())
}

/// protects against accidental duplicate statement ids before credx collects
/// the statement list into its index map.
///
/// `PresentationSchema::new_with_id` stores statements by id. checking here
/// ensures an accidental collision cannot silently replace one relation.
fn ensure_statement_shape(statements: &[Statements<BbsScheme>]) -> Result<(), CryptoAdapterError> {
    if statements.len() != CORE_STATEMENT_COUNT {
        return Err(CryptoAdapterError::StatementShapeInvariant {
            expected: CORE_STATEMENT_COUNT,
            actual: statements.len(),
        });
    }

    let mut ids = BTreeSet::new();

    for statement in statements {
        if !ids.insert(statement.id()) {
            return Err(CryptoAdapterError::StatementIdCollision);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use credx::{
        create_domain_proof_generator, issuer::Issuer, knox::bbs::BbsScheme, statement::Statements,
    };

    use domain_model::{
        Audience, CredentialProfileId, Did, EducationPolicyV1, EmploymentPolicyV1,
        IssuerDefinitionDigest, PolicyId, PolicyVersion, ProofProfileId, RequestId, RequestNonce,
        RequestVersion, VerificationPolicyV1, VerificationRequestV1, VerifierContextV1,
    };

    use protocol::{
        encode_issuer_definition_digest, encode_request_nonce, range_blinder_generator_domain,
        range_message_generator_domain,
    };

    use crate::backend_schema::{education_credential_schema, employment_credential_schema};
    use protocol::constants::{REQUEST_NONCE_BYTES, REQUEST_VERSION};

    fn definition_digest(byte: u8) -> IssuerDefinitionDigest {
        IssuerDefinitionDigest::new(encode_issuer_definition_digest(&[byte; 32])).unwrap()
    }

    fn sample_request() -> VerificationRequestV1 {
        VerificationRequestV1 {
            version: RequestVersion::new(REQUEST_VERSION).unwrap(),

            request_id: RequestId::new("request-001").unwrap(),

            verifier: VerifierContextV1 {
                did: Did::new("did:web:verifier.example").unwrap(),

                audience: Audience::new("https://verifier.example").unwrap(),
            },

            created_at: 1_786_387_200,
            expires_at: 1_786_387_500,
            verification_day: 20_675,

            nonce: RequestNonce::new(encode_request_nonce(&[0_u8; REQUEST_NONCE_BYTES])).unwrap(),

            proof_profile: ProofProfileId::new("credx-bbs-v1").unwrap(),

            policy: VerificationPolicyV1 {
                policy_id: PolicyId::new("employment-eligibility-v1").unwrap(),

                policy_version: PolicyVersion::new(1),

                education: EducationPolicyV1 {
                    credential_profile: CredentialProfileId::new(education::PROFILE_ID).unwrap(),

                    accepted_definition_digests: vec![definition_digest(0x11)],

                    minimum_isced_level: 6,
                    maximum_isced_level: 8,
                },

                employment: EmploymentPolicyV1 {
                    credential_profile: CredentialProfileId::new(employment_income::PROFILE_ID)
                        .unwrap(),

                    accepted_definition_digests: vec![definition_digest(0x22)],

                    minimum_annual_income_inr: 800_000,
                },

                require_same_holder_binding: true,
                require_current_validity: true,
            },
        }
    }

    fn issuer_publics() -> (BbsIssuerPublic, BbsIssuerPublic) {
        let education_schema = education_credential_schema().unwrap();

        let employment_schema = employment_credential_schema().unwrap();

        let (education_public, _education_secret) = Issuer::<BbsScheme>::new(&education_schema);

        let (employment_public, _employment_secret) = Issuer::<BbsScheme>::new(&employment_schema);

        (
            BbsIssuerPublic::from_backend(education_public),
            BbsIssuerPublic::from_backend(employment_public),
        )
    }

    #[test]
    fn compiler_produces_the_exact_v1_statement_order() {
        let (education_public, employment_public) = issuer_publics();

        let compiled =
            compile_presentation_schema(&education_public, &employment_public, &sample_request())
                .unwrap();

        let mut expected = vec![
            SIG_EDUCATION.to_owned(),
            SIG_EMPLOYMENT.to_owned(),
            EQ_HOLDER_LINK_SECRET.to_owned(),
        ];

        for name in RangeLogicalName::ALL {
            expected.push(name.commitment_statement_id().to_owned());

            expected.push(name.range_statement_id().to_owned());
        }

        assert_eq!(compiled.statement_count(), CORE_STATEMENT_COUNT);

        assert_eq!(compiled.statement_ids(), expected);
    }

    #[test]
    fn equality_links_claim_index_one_in_both_credentials() {
        let (education_public, employment_public) = issuer_publics();

        let compiled =
            compile_presentation_schema(&education_public, &employment_public, &sample_request())
                .unwrap();

        let equality = compiled
            .inner
            .statements
            .get(EQ_HOLDER_LINK_SECRET)
            .unwrap();

        let Statements::Equality(equality) = equality else {
            panic!("holder link relation must be an equality statement");
        };

        assert_eq!(
            equality.ref_id_claim_index.get(SIG_EDUCATION).copied(),
            Some(indexes::education::HOLDER_LINK_SECRET)
        );

        assert_eq!(
            equality.ref_id_claim_index.get(SIG_EMPLOYMENT).copied(),
            Some(indexes::employment_income::HOLDER_LINK_SECRET)
        );
    }

    #[test]
    fn every_range_uses_the_exact_claim_bound_and_generator() {
        let (education_public, employment_public) = issuer_publics();

        let request = sample_request();

        let compiled =
            compile_presentation_schema(&education_public, &employment_public, &request).unwrap();

        let verification_day = isize::try_from(request.verification_day).unwrap();

        let expected = [
            (
                RangeLogicalName::EducationIscedLevel,
                SIG_EDUCATION,
                indexes::education::ISCED_LEVEL,
                Some(6),
                Some(8),
            ),
            (
                RangeLogicalName::EmploymentAnnualIncomeInr,
                SIG_EMPLOYMENT,
                indexes::employment_income::ANNUAL_INCOME_INR,
                Some(800_000),
                None,
            ),
            (
                RangeLogicalName::EducationValidFromDay,
                SIG_EDUCATION,
                indexes::education::VALID_FROM_DAY,
                None,
                Some(verification_day),
            ),
            (
                RangeLogicalName::EducationValidUntilDay,
                SIG_EDUCATION,
                indexes::education::VALID_UNTIL_DAY,
                Some(verification_day),
                None,
            ),
            (
                RangeLogicalName::EmploymentValidFromDay,
                SIG_EMPLOYMENT,
                indexes::employment_income::VALID_FROM_DAY,
                None,
                Some(verification_day),
            ),
            (
                RangeLogicalName::EmploymentValidUntilDay,
                SIG_EMPLOYMENT,
                indexes::employment_income::VALID_UNTIL_DAY,
                Some(verification_day),
                None,
            ),
        ];

        for (name, signature_id, claim, lower, upper) in expected {
            let commitment = compiled
                .inner
                .statements
                .get(name.commitment_statement_id())
                .unwrap();

            let Statements::Commitment(commitment) = commitment else {
                panic!("expected commitment statement");
            };

            assert_eq!(commitment.reference_id, signature_id);

            assert_eq!(commitment.claim, claim);

            assert_eq!(
                commitment.message_generator,
                create_domain_proof_generator(range_message_generator_domain(name,).as_bytes(),)
            );

            assert_eq!(
                commitment.blinder_generator,
                create_domain_proof_generator(range_blinder_generator_domain(name,).as_bytes(),)
            );

            let range = compiled
                .inner
                .statements
                .get(name.range_statement_id())
                .unwrap();

            let Statements::Range(range) = range else {
                panic!("expected range statement");
            };

            assert_eq!(range.reference_id, name.commitment_statement_id());

            assert_eq!(range.signature_id, signature_id);

            assert_eq!(range.claim, claim);

            assert_eq!(range.lower, lower);

            assert_eq!(range.upper, upper);
        }
    }

    #[test]
    fn same_public_material_reconstructs_identical_schema() {
        let (education_public, employment_public) = issuer_publics();

        let education_json = education_public.to_json_vec().unwrap();

        let employment_json = employment_public.to_json_vec().unwrap();

        let education_a = BbsIssuerPublic::from_json_slice(&education_json).unwrap();

        let education_b = BbsIssuerPublic::from_json_slice(&education_json).unwrap();

        let employment_a = BbsIssuerPublic::from_json_slice(&employment_json).unwrap();

        let employment_b = BbsIssuerPublic::from_json_slice(&employment_json).unwrap();

        let request = sample_request();

        let first = compile_presentation_schema(&education_a, &employment_a, &request).unwrap();

        let second = compile_presentation_schema(&education_b, &employment_b, &request).unwrap();

        assert_eq!(first.id(), second.id());

        assert_eq!(first.statement_ids(), second.statement_ids());

        assert_eq!(
            serde_json::to_vec(&first.inner).unwrap(),
            serde_json::to_vec(&second.inner).unwrap()
        );
    }

    #[test]
    fn unsupported_profile_is_rejected_before_compilation() {
        let (education_public, employment_public) = issuer_publics();

        let mut request = sample_request();

        request.policy.education.credential_profile =
            CredentialProfileId::new("UnexpectedCredentialV1").unwrap();

        assert_eq!(
            compile_presentation_schema(&education_public, &employment_public, &request,)
                .unwrap_err(),
            CryptoAdapterError::UnsupportedCredentialProfile {
                slot: "education",
                expected: education::PROFILE_ID,
                found: "UnexpectedCredentialV1".to_owned(),
            }
        );
    }

    #[test]
    fn wrong_issuer_claim_layout_is_rejected() {
        let (mut education_public, employment_public) = issuer_publics();

        education_public.inner.schema.claims[indexes::education::ISCED_LEVEL].label =
            "not_isced_level".to_owned();

        assert_eq!(
            compile_presentation_schema(&education_public, &employment_public, &sample_request(),)
                .unwrap_err(),
            CryptoAdapterError::IssuerSchemaMismatch {
                slot: "education",
                profile: education::PROFILE_ID,
            }
        );
    }

    #[test]
    fn changing_income_threshold_changes_both_schema_id_and_range_bound() {
        let (education_public, employment_public) = issuer_publics();

        let request = sample_request();

        let first =
            compile_presentation_schema(&education_public, &employment_public, &request).unwrap();

        let mut changed = request.clone();

        changed.policy.employment.minimum_annual_income_inr = 900_000;

        let second =
            compile_presentation_schema(&education_public, &employment_public, &changed).unwrap();

        assert_ne!(first.id(), second.id());

        let first_range = first
            .inner
            .statements
            .get(RangeLogicalName::EmploymentAnnualIncomeInr.range_statement_id())
            .unwrap();

        let second_range = second
            .inner
            .statements
            .get(RangeLogicalName::EmploymentAnnualIncomeInr.range_statement_id())
            .unwrap();

        let Statements::Range(first_range) = first_range else {
            panic!("expected range statement");
        };

        let Statements::Range(second_range) = second_range else {
            panic!("expected range statement");
        };

        assert_eq!(first_range.lower, Some(800_000));

        assert_eq!(second_range.lower, Some(900_000));
    }

    #[test]
    fn compiler_rejects_request_values_outside_profile_domains() {
        let (education_public, employment_public) = issuer_publics();

        for verification_day in [-1, 100_001] {
            let mut request = sample_request();
            request.verification_day = verification_day;

            assert_eq!(
                compile_presentation_schema(&education_public, &employment_public, &request)
                    .unwrap_err(),
                CryptoAdapterError::RequestValueOutsideProfileDomain {
                    field: "verification_day",
                    minimum: education::EPOCH_DAY_MIN,
                    maximum: education::EPOCH_DAY_MAX,
                    value: verification_day,
                }
            );
        }

        for income_threshold in [-1, 1_000_000_000_001] {
            let mut request = sample_request();
            request.policy.employment.minimum_annual_income_inr = income_threshold;

            assert_eq!(
                compile_presentation_schema(&education_public, &employment_public, &request)
                    .unwrap_err(),
                CryptoAdapterError::RequestValueOutsideProfileDomain {
                    field: "policy.employment.minimum_annual_income_inr",
                    minimum: employment_income::ANNUAL_INCOME_INR_MIN,
                    maximum: employment_income::ANNUAL_INCOME_INR_MAX,
                    value: income_threshold,
                }
            );
        }
    }

    #[test]
    fn reconstruction_fingerprint_is_stable_for_identical_public_inputs() {
        let (education_public, employment_public) = issuer_publics();

        let education_json = education_public.to_json_vec().unwrap();

        let employment_json = employment_public.to_json_vec().unwrap();

        let request = sample_request();

        let first_education = BbsIssuerPublic::from_json_slice(&education_json).unwrap();

        let first_employment = BbsIssuerPublic::from_json_slice(&employment_json).unwrap();

        let second_education = BbsIssuerPublic::from_json_slice(&education_json).unwrap();

        let second_employment = BbsIssuerPublic::from_json_slice(&employment_json).unwrap();

        let first =
            compile_presentation_schema(&first_education, &first_employment, &request).unwrap();

        let second =
            compile_presentation_schema(&second_education, &second_employment, &request).unwrap();

        assert_eq!(
            first.reconstruction_fingerprint().unwrap(),
            second.reconstruction_fingerprint().unwrap()
        );
    }

    #[test]
    fn request_context_mutation_changes_reconstruction_fingerprint() {
        let (education_public, employment_public) = issuer_publics();

        let request = sample_request();

        let original =
            compile_presentation_schema(&education_public, &employment_public, &request).unwrap();

        let mut changed = request.clone();

        changed.verifier.audience = Audience::new("https://different-verifier.example").unwrap();

        let changed =
            compile_presentation_schema(&education_public, &employment_public, &changed).unwrap();

        assert_ne!(original.id(), changed.id());

        assert_ne!(
            original.reconstruction_fingerprint().unwrap(),
            changed.reconstruction_fingerprint().unwrap()
        );
    }

    #[test]
    fn verification_day_is_compiled_into_all_four_validity_ranges() {
        let (education_public, employment_public) = issuer_publics();

        let mut request = sample_request();

        request.verification_day = 21_000;

        let compiled =
            compile_presentation_schema(&education_public, &employment_public, &request).unwrap();

        let expected = [
            (RangeLogicalName::EducationValidFromDay, None, Some(21_000)),
            (RangeLogicalName::EducationValidUntilDay, Some(21_000), None),
            (RangeLogicalName::EmploymentValidFromDay, None, Some(21_000)),
            (
                RangeLogicalName::EmploymentValidUntilDay,
                Some(21_000),
                None,
            ),
        ];

        for (name, expected_lower, expected_upper) in expected {
            let statement = compiled
                .inner
                .statements
                .get(name.range_statement_id())
                .unwrap();

            let Statements::Range(range) = statement else {
                panic!("validity relation must remain a range statement");
            };

            assert_eq!(range.lower, expected_lower);

            assert_eq!(range.upper, expected_upper);
        }
    }
}
