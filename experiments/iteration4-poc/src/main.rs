#[cfg(not(target_pointer_width = "64"))]
compile_error!("PP-DID-ZKP PoC requires a 64-bit Rust target");

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use blsful::inner_types::*;
use credx::blind::BlindCredentialRequest;
use credx::claim::{
    ClaimData, ClaimType, ClaimValidator, HashedClaim, NumberClaim, RevocationClaim, ScalarClaim,
};
use credx::credential::{ClaimSchema, CredentialBundle, CredentialSchema};
use credx::issuer::{Issuer, IssuerPublic};
use credx::knox::bbs::BbsScheme;
use credx::presentation::{Presentation, PresentationCredential, PresentationSchema};
use credx::statement::{
    CommitmentStatement, EqualityStatement, RangeStatement, SignatureStatement, Statements,
};
use credx::{create_domain_proof_generator, CredxResult};
use indexmap::{indexmap, IndexMap};
use maplit::btreemap;
use rand_core::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

const CREDX_REVISION: &str = "691297a7f9ffcc1f51a5d30741086402d64544c9";

const SIG_EDU: &str = "sig.education";
const SIG_EMP: &str = "sig.employment";
const EQ_LINK: &str = "eq.holder_link_secret";

const EDU_REVOCATION: usize = 0;
const EDU_LINK_SECRET: usize = 1;
const EDU_ISCED_LEVEL: usize = 2;
const EDU_DEGREE_NAME: usize = 3;
const EDU_FIELD_OF_STUDY: usize = 4;
const EDU_GRADUATION_DAY: usize = 5;
const EDU_VALID_FROM: usize = 6;
const EDU_VALID_UNTIL: usize = 7;

const EMP_REVOCATION: usize = 0;
const EMP_LINK_SECRET: usize = 1;
const EMP_INCOME: usize = 2;
const EMP_START_DAY: usize = 3;
const EMP_VALID_FROM: usize = 4;
const EMP_VALID_UNTIL: usize = 5;

const VERIFICATION_DAY: isize = 20_675; // 2026-08-10 UTC epoch day
const VALID_FROM_DAY: isize = 20_454; // 2026-01-01
const VALID_UNTIL_DAY: isize = 20_818; // 2026-12-31
const GRADUATION_DAY: isize = 20_300;
const EMPLOYMENT_START_DAY: isize = 20_500;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct VerificationRequestV1 {
    version: String,
    request_id: String,
    verifier_did: String,
    audience: String,
    created_at: i64,
    expires_at: i64,
    verification_day: isize,
    nonce: String,
    proof_profile: String,
    policy: PolicyV1,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PolicyV1 {
    policy_id: String,
    policy_version: u32,
    accepted_education_definition_digest: String,
    accepted_employment_definition_digest: String,
    minimum_isced_level: isize,
    maximum_isced_level: isize,
    minimum_annual_income_inr: isize,
    require_same_holder_binding: bool,
    require_current_validity: bool,
}

fn education_schema() -> CredentialSchema {
    CredentialSchema::new(
        Some("EducationCredentialV1"),
        Some("PP-DID-ZKP education credential profile"),
        &["holder_link_secret"],
        &[
            ClaimSchema {
                claim_type: ClaimType::Revocation,
                label: "revocation_id".into(),
                print_friendly: false,
                validators: vec![],
            },
            ClaimSchema {
                claim_type: ClaimType::Scalar,
                label: "holder_link_secret".into(),
                print_friendly: false,
                validators: vec![],
            },
            ClaimSchema {
                claim_type: ClaimType::Number,
                label: "isced_level".into(),
                print_friendly: true,
                validators: vec![ClaimValidator::Range {
                    min: Some(0),
                    max: Some(8),
                }],
            },
            ClaimSchema {
                claim_type: ClaimType::Hashed,
                label: "degree_name".into(),
                print_friendly: true,
                validators: vec![],
            },
            ClaimSchema {
                claim_type: ClaimType::Hashed,
                label: "field_of_study".into(),
                print_friendly: true,
                validators: vec![],
            },
            ClaimSchema {
                claim_type: ClaimType::Number,
                label: "graduation_day".into(),
                print_friendly: true,
                validators: vec![ClaimValidator::Range {
                    min: Some(0),
                    max: Some(100_000),
                }],
            },
            ClaimSchema {
                claim_type: ClaimType::Number,
                label: "valid_from_day".into(),
                print_friendly: true,
                validators: vec![ClaimValidator::Range {
                    min: Some(0),
                    max: Some(100_000),
                }],
            },
            ClaimSchema {
                claim_type: ClaimType::Number,
                label: "valid_until_day".into(),
                print_friendly: true,
                validators: vec![ClaimValidator::Range {
                    min: Some(0),
                    max: Some(100_000),
                }],
            },
        ],
    )
    .unwrap()
}

fn employment_schema() -> CredentialSchema {
    CredentialSchema::new(
        Some("EmploymentIncomeCredentialV1"),
        Some("PP-DID-ZKP employment and income credential profile"),
        &["holder_link_secret"],
        &[
            ClaimSchema {
                claim_type: ClaimType::Revocation,
                label: "revocation_id".into(),
                print_friendly: false,
                validators: vec![],
            },
            ClaimSchema {
                claim_type: ClaimType::Scalar,
                label: "holder_link_secret".into(),
                print_friendly: false,
                validators: vec![],
            },
            ClaimSchema {
                claim_type: ClaimType::Number,
                label: "annual_income_inr".into(),
                print_friendly: true,
                validators: vec![ClaimValidator::Range {
                    min: Some(0),
                    max: Some(1_000_000_000_000isize),
                }],
            },
            ClaimSchema {
                claim_type: ClaimType::Number,
                label: "employment_start_day".into(),
                print_friendly: true,
                validators: vec![ClaimValidator::Range {
                    min: Some(0),
                    max: Some(100_000),
                }],
            },
            ClaimSchema {
                claim_type: ClaimType::Number,
                label: "valid_from_day".into(),
                print_friendly: true,
                validators: vec![ClaimValidator::Range {
                    min: Some(0),
                    max: Some(100_000),
                }],
            },
            ClaimSchema {
                claim_type: ClaimType::Number,
                label: "valid_until_day".into(),
                print_friendly: true,
                validators: vec![ClaimValidator::Range {
                    min: Some(0),
                    max: Some(100_000),
                }],
            },
        ],
    )
    .unwrap()
}

#[allow(clippy::too_many_arguments)]
fn issue_education(
    static_public: &IssuerPublic<BbsScheme>,
    issuer: &mut Issuer<BbsScheme>,
    link_secret: Scalar,
    revocation_id: &str,
    isced_level: isize,
    valid_from_day: isize,
    valid_until_day: isize,
    print_timing: bool,
) -> CredentialBundle<BbsScheme> {
    let blind_claims: BTreeMap<String, ClaimData> = btreemap! {
        "holder_link_secret".to_string() => ScalarClaim::from(link_secret).into()
    };

    let t = Instant::now();
    let (request, blinder) = BlindCredentialRequest::new(static_public, &blind_claims).unwrap();
    if print_timing {
        println!("blind request (education): {:?}", t.elapsed());
    }

    // request.verify(issuer).unwrap();

    let known_claims: BTreeMap<String, ClaimData> = btreemap! {
        "revocation_id".to_string() => RevocationClaim::from(revocation_id).into(),
        "isced_level".to_string() => NumberClaim::from(isced_level).into(),
        "degree_name".to_string() => HashedClaim::from("B.Tech").into(),
        "field_of_study".to_string() => HashedClaim::from("Computer Engineering").into(),
        "graduation_day".to_string() => NumberClaim::from(GRADUATION_DAY).into(),
        "valid_from_day".to_string() => NumberClaim::from(valid_from_day).into(),
        "valid_until_day".to_string() => NumberClaim::from(valid_until_day).into(),
    };

    let t = Instant::now();
    let blind_bundle = issuer
        .blind_sign_credential(&request, &known_claims)
        .unwrap();
    if print_timing {
        println!("blind sign (education): {:?}", t.elapsed());
    }

    let t = Instant::now();
    let credential = blind_bundle.to_unblinded(&blind_claims, blinder).unwrap();
    if print_timing {
        println!("unblind (education): {:?}", t.elapsed());
    }
    credential
}

#[allow(clippy::too_many_arguments)]
fn issue_employment(
    static_public: &IssuerPublic<BbsScheme>,
    issuer: &mut Issuer<BbsScheme>,
    link_secret: Scalar,
    revocation_id: &str,
    annual_income_inr: isize,
    valid_from_day: isize,
    valid_until_day: isize,
    print_timing: bool,
) -> CredentialBundle<BbsScheme> {
    let blind_claims: BTreeMap<String, ClaimData> = btreemap! {
        "holder_link_secret".to_string() => ScalarClaim::from(link_secret).into()
    };

    let t = Instant::now();
    let (request, blinder) = BlindCredentialRequest::new(static_public, &blind_claims).unwrap();
    if print_timing {
        println!("blind request (employment): {:?}", t.elapsed());
    }

    // request.verify(issuer).unwrap();

    let known_claims: BTreeMap<String, ClaimData> = btreemap! {
        "revocation_id".to_string() => RevocationClaim::from(revocation_id).into(),
        "annual_income_inr".to_string() => NumberClaim::from(annual_income_inr).into(),
        "employment_start_day".to_string() => NumberClaim::from(EMPLOYMENT_START_DAY).into(),
        "valid_from_day".to_string() => NumberClaim::from(valid_from_day).into(),
        "valid_until_day".to_string() => NumberClaim::from(valid_until_day).into(),
    };

    let t = Instant::now();
    let blind_bundle = issuer
        .blind_sign_credential(&request, &known_claims)
        .unwrap();
    if print_timing {
        println!("blind sign (employment): {:?}", t.elapsed());
    }

    let t = Instant::now();
    let credential = blind_bundle.to_unblinded(&blind_claims, blinder).unwrap();
    if print_timing {
        println!("unblind (employment): {:?}", t.elapsed());
    }
    credential
}

fn make_request(min_income: isize, verification_day: isize) -> VerificationRequestV1 {
    let mut nonce = [0u8; 32];
    let mut rng = rand_core::OsRng;
    rng.fill_bytes(&mut nonce);

    VerificationRequestV1 {
        version: "PPDIDZKP-REQUEST-V1".into(),
        request_id: "poc-request-001".into(),
        verifier_did: "did:web:verifier.example".into(),
        audience: "https://verifier.example".into(),
        created_at: 1_786_387_200,
        expires_at: 1_786_387_500,
        verification_day,
        nonce: URL_SAFE_NO_PAD.encode(nonce),
        proof_profile: "credx-bbs-v1".into(),
        policy: PolicyV1 {
            policy_id: "employment-eligibility-v1".into(),
            policy_version: 1,
            accepted_education_definition_digest: "poc-education-definition".into(),
            accepted_employment_definition_digest: "poc-employment-definition".into(),
            minimum_isced_level: 6,
            maximum_isced_level: 8,
            minimum_annual_income_inr: min_income,
            require_same_holder_binding: true,
            require_current_validity: true,
        },
    }
}

fn request_digest(request: &VerificationRequestV1) -> [u8; 32] {
    let canonical = serde_json_canonicalizer::to_vec(request).unwrap();
    let mut hasher = Sha256::new();
    hasher.update(b"PPDIDZKP-REQUEST-V1\0");
    hasher.update(canonical);
    hasher.finalize().into()
}

fn schema_id(request: &VerificationRequestV1) -> String {
    format!(
        "ppdidzkp:req:v1:{}",
        URL_SAFE_NO_PAD.encode(request_digest(request))
    )
}

fn nonce_bytes(request: &VerificationRequestV1) -> Vec<u8> {
    let nonce = URL_SAFE_NO_PAD.decode(&request.nonce).unwrap();
    assert_eq!(nonce.len(), 32);
    nonce
}

fn range_pair(
    signature_id: &str,
    claim: usize,
    logical_name: &str,
    lower: Option<isize>,
    upper: Option<isize>,
) -> (Statements<BbsScheme>, Statements<BbsScheme>) {
    let commitment_id = format!("commit.{logical_name}");
    let range_id = format!("range.{logical_name}");

    let message_domain = format!("PPDIDZKP-V1:commit:{logical_name}:message");
    let blinder_domain = format!("PPDIDZKP-V1:commit:{logical_name}:blinder");

    let commitment = CommitmentStatement {
        id: commitment_id.clone(),
        reference_id: signature_id.to_string(),
        message_generator: create_domain_proof_generator(message_domain.as_bytes()),
        blinder_generator: create_domain_proof_generator(blinder_domain.as_bytes()),
        claim,
    };

    let range = RangeStatement {
        id: range_id,
        reference_id: commitment_id,
        signature_id: signature_id.to_string(),
        claim,
        lower,
        upper,
    };

    (commitment.into(), range.into())
}

fn build_presentation_schema(
    education_public: &IssuerPublic<BbsScheme>,
    employment_public: &IssuerPublic<BbsScheme>,
    request: &VerificationRequestV1,
) -> PresentationSchema<BbsScheme> {
    let education_signature = SignatureStatement {
        disclosed: BTreeSet::new(),
        id: SIG_EDU.to_string(),
        issuer: education_public.clone(),
    };

    let employment_signature = SignatureStatement {
        disclosed: BTreeSet::new(),
        id: SIG_EMP.to_string(),
        issuer: employment_public.clone(),
    };

    let equality = EqualityStatement {
        id: EQ_LINK.to_string(),
        ref_id_claim_index: indexmap! {
            SIG_EDU.to_string() => EDU_LINK_SECRET,
            SIG_EMP.to_string() => EMP_LINK_SECRET,
        },
    };

    let mut statements: Vec<Statements<BbsScheme>> = vec![
        education_signature.into(),
        employment_signature.into(),
        equality.into(),
    ];

    let pairs = [
        range_pair(
            SIG_EDU,
            EDU_ISCED_LEVEL,
            "education.isced_level",
            Some(request.policy.minimum_isced_level),
            Some(request.policy.maximum_isced_level),
        ),
        range_pair(
            SIG_EMP,
            EMP_INCOME,
            "employment.annual_income_inr",
            Some(request.policy.minimum_annual_income_inr),
            None,
        ),
        range_pair(
            SIG_EDU,
            EDU_VALID_FROM,
            "education.valid_from_day",
            None,
            Some(request.verification_day),
        ),
        range_pair(
            SIG_EDU,
            EDU_VALID_UNTIL,
            "education.valid_until_day",
            Some(request.verification_day),
            None,
        ),
        range_pair(
            SIG_EMP,
            EMP_VALID_FROM,
            "employment.valid_from_day",
            None,
            Some(request.verification_day),
        ),
        range_pair(
            SIG_EMP,
            EMP_VALID_UNTIL,
            "employment.valid_until_day",
            Some(request.verification_day),
            None,
        ),
    ];

    for (commitment, range) in pairs {
        statements.push(commitment);
        statements.push(range);
    }

    PresentationSchema::new_with_id(&statements, &schema_id(request))
}

fn presentation_credentials(
    education: &CredentialBundle<BbsScheme>,
    employment: &CredentialBundle<BbsScheme>,
) -> IndexMap<String, PresentationCredential<BbsScheme>> {
    indexmap! {
        SIG_EDU.to_string() => education.credential.clone().into(),
        SIG_EMP.to_string() => employment.credential.clone().into(),
    }
}

fn try_create_presentation(
    education: &CredentialBundle<BbsScheme>,
    employment: &CredentialBundle<BbsScheme>,
    education_public: &IssuerPublic<BbsScheme>,
    employment_public: &IssuerPublic<BbsScheme>,
    request: &VerificationRequestV1,
) -> CredxResult<Presentation<BbsScheme>> {
    let credentials = presentation_credentials(education, employment);
    let schema = build_presentation_schema(education_public, employment_public, request);
    Presentation::create(&credentials, &schema, &nonce_bytes(request))
}

fn assert_pass(name: &str, condition: bool) {
    if condition {
        println!("[PASS] {name}");
    } else {
        panic!("[FAIL] {name}");
    }
}

fn duration_ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    let idx = ((sorted.len() as f64 * p).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    sorted[idx]
}

fn benchmark_presentations(
    education: &CredentialBundle<BbsScheme>,
    employment: &CredentialBundle<BbsScheme>,
    education_public: &IssuerPublic<BbsScheme>,
    employment_public: &IssuerPublic<BbsScheme>,
    request: &VerificationRequestV1,
) {
    const WARMUP: usize = 3;
    const RUNS: usize = 30;

    let schema = build_presentation_schema(education_public, employment_public, request);
    let credentials = presentation_credentials(education, employment);
    let nonce = nonce_bytes(request);

    for _ in 0..WARMUP {
        let p = Presentation::create(&credentials, &schema, &nonce).unwrap();
        p.verify(&schema, &nonce).unwrap();
    }

    let mut prove_ms = Vec::with_capacity(RUNS);
    let mut verify_ms = Vec::with_capacity(RUNS);
    let mut sizes = Vec::with_capacity(RUNS);

    for _ in 0..RUNS {
        let t = Instant::now();
        let p = Presentation::create(&credentials, &schema, &nonce).unwrap();
        prove_ms.push(duration_ms(t.elapsed()));

        let bytes = serde_bare::to_vec(&p).unwrap();
        sizes.push(bytes.len());

        let t = Instant::now();
        p.verify(&schema, &nonce).unwrap();
        verify_ms.push(duration_ms(t.elapsed()));
    }

    prove_ms.sort_by(f64::total_cmp);
    verify_ms.sort_by(f64::total_cmp);
    sizes.sort_unstable();

    println!("\n=== PoC crypto benchmark ({RUNS} measured runs, {WARMUP} warmups) ===");
    println!(
        "prove:  median={:.3} ms, p95={:.3} ms, min={:.3} ms, max={:.3} ms",
        percentile(&prove_ms, 0.50),
        percentile(&prove_ms, 0.95),
        prove_ms[0],
        prove_ms[RUNS - 1]
    );
    println!(
        "verify: median={:.3} ms, p95={:.3} ms, min={:.3} ms, max={:.3} ms",
        percentile(&verify_ms, 0.50),
        percentile(&verify_ms, 0.95),
        verify_ms[0],
        verify_ms[RUNS - 1]
    );
    println!(
        "proof bytes (serde_bare): median={}, min={}, max={}",
        sizes[RUNS / 2],
        sizes[0],
        sizes[RUNS - 1]
    );
}

fn main() {
    println!("PP-DID-ZKP Iteration 4 PoC");
    println!("credx revision: {CREDX_REVISION}\n");

    // Sanity-check our frozen claim indices.
    assert_eq!(EDU_REVOCATION, 0);
    assert_eq!(EDU_DEGREE_NAME, 3);
    assert_eq!(EDU_FIELD_OF_STUDY, 4);
    assert_eq!(EDU_GRADUATION_DAY, 5);
    assert_eq!(EMP_REVOCATION, 0);
    assert_eq!(EMP_START_DAY, 3);

    let edu_schema = education_schema();
    let emp_schema = employment_schema();

    let t = Instant::now();
    let (edu_public_static, mut edu_issuer) = Issuer::<BbsScheme>::new(&edu_schema);
    println!("issuer bootstrap (education): {:?}", t.elapsed());

    let t = Instant::now();
    let (emp_public_static, mut emp_issuer) = Issuer::<BbsScheme>::new(&emp_schema);
    println!("issuer bootstrap (employment): {:?}\n", t.elapsed());

    // Validate the exact public-definition serialization strategy.
    let edu_json = serde_json::to_vec(&edu_public_static).unwrap();
    let emp_json = serde_json::to_vec(&emp_public_static).unwrap();
    let edu_public_roundtrip: IssuerPublic<BbsScheme> = serde_json::from_slice(&edu_json).unwrap();
    let emp_public_roundtrip: IssuerPublic<BbsScheme> = serde_json::from_slice(&emp_json).unwrap();
    assert_pass("IssuerPublic<BbsScheme> JSON round-trip", true);

    let link_secret = Scalar::random(rand_core::OsRng);

    let education = issue_education(
        &edu_public_static,
        &mut edu_issuer,
        link_secret,
        "edu-rev-001",
        6,
        VALID_FROM_DAY,
        VALID_UNTIL_DAY,
        true,
    );
    let employment = issue_employment(
        &emp_public_static,
        &mut emp_issuer,
        link_secret,
        "emp-rev-001",
        1_200_000,
        VALID_FROM_DAY,
        VALID_UNTIL_DAY,
        true,
    );

    let request = make_request(800_000, VERIFICATION_DAY);
    let schema_prover = build_presentation_schema(&edu_public_static, &emp_public_static, &request);
    let creds = presentation_credentials(&education, &employment);
    let nonce = nonce_bytes(&request);

    let t = Instant::now();
    let presentation = Presentation::create(&creds, &schema_prover, &nonce).unwrap();
    println!("proof generation (first): {:?}", t.elapsed());

    let proof_bytes = serde_bare::to_vec(&presentation).unwrap();
    println!(
        "proof size (first, serde_bare): {} bytes",
        proof_bytes.len()
    );

    // Verifier independently reconstructs the schema using JSON-roundtripped issuer definitions.
    let schema_verifier =
        build_presentation_schema(&edu_public_roundtrip, &emp_public_roundtrip, &request);
    let presentation_wire: Presentation<BbsScheme> = serde_bare::from_slice(&proof_bytes).unwrap();

    let t = Instant::now();
    let happy_verify = presentation_wire.verify(&schema_verifier, &nonce);
    println!("proof verification (first): {:?}\n", t.elapsed());
    assert_pass("happy path compound presentation", happy_verify.is_ok());

    // Wrong nonce must fail.
    let mut wrong_nonce = nonce.clone();
    wrong_nonce[0] ^= 0x01;
    assert_pass(
        "wrong presentation nonce rejected",
        presentation_wire
            .verify(&schema_verifier, &wrong_nonce)
            .is_err(),
    );

    // Changed threshold after proof generation must fail.
    let mut higher_threshold_request = request.clone();
    higher_threshold_request.policy.minimum_annual_income_inr = 1_300_000;
    let higher_threshold_schema = build_presentation_schema(
        &edu_public_roundtrip,
        &emp_public_roundtrip,
        &higher_threshold_request,
    );
    assert_pass(
        "changed income threshold rejected",
        presentation_wire
            .verify(
                &higher_threshold_schema,
                &nonce_bytes(&higher_threshold_request),
            )
            .is_err(),
    );

    // Changed verifier context/day must fail even if the new day could still satisfy the credentials.
    let mut changed_day_request = request.clone();
    changed_day_request.verification_day += 1;
    let changed_day_schema = build_presentation_schema(
        &edu_public_roundtrip,
        &emp_public_roundtrip,
        &changed_day_request,
    );
    assert_pass(
        "changed verification day/request digest rejected",
        presentation_wire
            .verify(&changed_day_schema, &nonce_bytes(&changed_day_request))
            .is_err(),
    );

    let mut changed_audience_request = request.clone();
    changed_audience_request.audience = "https://attacker.example".into();
    let changed_audience_schema = build_presentation_schema(
        &edu_public_roundtrip,
        &emp_public_roundtrip,
        &changed_audience_request,
    );
    assert_pass(
        "changed audience rejected",
        presentation_wire
            .verify(
                &changed_audience_schema,
                &nonce_bytes(&changed_audience_request),
            )
            .is_err(),
    );

    // Replacing an issuer definition/key must fail.
    let (fake_edu_public, _fake_edu_issuer) = Issuer::<BbsScheme>::new(&edu_schema);
    let fake_issuer_schema =
        build_presentation_schema(&fake_edu_public, &emp_public_roundtrip, &request);
    assert_pass(
        "wrong education issuer definition rejected",
        presentation_wire
            .verify(&fake_issuer_schema, &nonce)
            .is_err(),
    );

    // Cryptographically tampered, but still structurally valid presentation must fail.
    //
    // We alter the Fiat-Shamir challenge at the object level and serialize the
    // resulting Presentation normally. This keeps the wire representation valid,
    // allowing us to test cryptographic integrity rather than malformed decoding.

    let mut tampered_presentation = presentation_wire.clone();

    tampered_presentation.challenge += Scalar::ONE;

    let tampered_bytes = serde_bare::to_vec(&tampered_presentation).unwrap();

    let tampered_wire: Presentation<BbsScheme> = serde_bare::from_slice(&tampered_bytes).unwrap();

    assert_pass(
        "tampered presentation challenge rejected",
        tampered_wire.verify(&schema_verifier, &nonce).is_err(),
    );

    // Same credentials in a fresh verification session must produce a different wire presentation.
    let fresh_request = make_request(800_000, VERIFICATION_DAY);
    let fresh_schema =
        build_presentation_schema(&edu_public_roundtrip, &emp_public_roundtrip, &fresh_request);
    let fresh_nonce = nonce_bytes(&fresh_request);
    let fresh_presentation = Presentation::create(&creds, &fresh_schema, &fresh_nonce).unwrap();
    let fresh_bytes = serde_bare::to_vec(&fresh_presentation).unwrap();
    assert_pass(
        "fresh presentation bytes differ",
        fresh_bytes != proof_bytes,
    );
    assert_pass(
        "fresh presentation verifies",
        fresh_presentation
            .verify(&fresh_schema, &fresh_nonce)
            .is_ok(),
    );

    // Different hidden link secrets must fail compound equality.
    let edu_secret_2 = Scalar::random(rand_core::OsRng);
    let emp_secret_2 = Scalar::random(rand_core::OsRng);
    let education_wrong_secret = issue_education(
        &edu_public_static,
        &mut edu_issuer,
        edu_secret_2,
        "edu-rev-002",
        6,
        VALID_FROM_DAY,
        VALID_UNTIL_DAY,
        false,
    );
    let employment_wrong_secret = issue_employment(
        &emp_public_static,
        &mut emp_issuer,
        emp_secret_2,
        "emp-rev-002",
        1_200_000,
        VALID_FROM_DAY,
        VALID_UNTIL_DAY,
        false,
    );
    assert_pass(
        "different cross-credential link secrets rejected",
        try_create_presentation(
            &education_wrong_secret,
            &employment_wrong_secret,
            &edu_public_static,
            &emp_public_static,
            &request,
        )
        .is_err(),
    );

    // ISCED level below policy must fail.
    let education_low_isced = issue_education(
        &edu_public_static,
        &mut edu_issuer,
        link_secret,
        "edu-rev-003",
        5,
        VALID_FROM_DAY,
        VALID_UNTIL_DAY,
        false,
    );
    assert_pass(
        "ISCED below 6 rejected",
        try_create_presentation(
            &education_low_isced,
            &employment,
            &edu_public_static,
            &emp_public_static,
            &request,
        )
        .is_err(),
    );

    // Income below policy must fail.
    let employment_low_income = issue_employment(
        &emp_public_static,
        &mut emp_issuer,
        link_secret,
        "emp-rev-003",
        600_000,
        VALID_FROM_DAY,
        VALID_UNTIL_DAY,
        false,
    );
    assert_pass(
        "income below threshold rejected",
        try_create_presentation(
            &education,
            &employment_low_income,
            &edu_public_static,
            &emp_public_static,
            &request,
        )
        .is_err(),
    );

    // Expired education credential must fail hidden date proof.
    let education_expired = issue_education(
        &edu_public_static,
        &mut edu_issuer,
        link_secret,
        "edu-rev-004",
        6,
        VALID_FROM_DAY,
        VERIFICATION_DAY - 1,
        false,
    );
    assert_pass(
        "expired education credential rejected",
        try_create_presentation(
            &education_expired,
            &employment,
            &edu_public_static,
            &emp_public_static,
            &request,
        )
        .is_err(),
    );

    // Employment credential not yet valid must fail hidden date proof.
    let employment_future = issue_employment(
        &emp_public_static,
        &mut emp_issuer,
        link_secret,
        "emp-rev-004",
        1_200_000,
        VERIFICATION_DAY + 1,
        VALID_UNTIL_DAY + 100,
        false,
    );
    assert_pass(
        "not-yet-valid employment credential rejected",
        try_create_presentation(
            &education,
            &employment_future,
            &edu_public_static,
            &emp_public_static,
            &request,
        )
        .is_err(),
    );

    // Issuer secret-state persistence round-trip must retain signing ability.
    let issuer_state = serde_json::to_vec(&edu_issuer).unwrap();
    let mut restored_edu_issuer: Issuer<BbsScheme> = serde_json::from_slice(&issuer_state).unwrap();
    let education_after_restart = issue_education(
        &edu_public_static,
        &mut restored_edu_issuer,
        link_secret,
        "edu-rev-005",
        7,
        VALID_FROM_DAY,
        VALID_UNTIL_DAY,
        false,
    );
    assert_pass(
        "restored issuer state can issue credential verified by frozen definition",
        try_create_presentation(
            &education_after_restart,
            &employment,
            &edu_public_static,
            &emp_public_static,
            &request,
        )
        .and_then(|p| {
            let s = build_presentation_schema(&edu_public_static, &emp_public_static, &request);
            p.verify(&s, &nonce)
        })
        .is_ok(),
    );

    benchmark_presentations(
        &education,
        &employment,
        &edu_public_static,
        &emp_public_static,
        &request,
    );

    println!("\nALL ITERATION-4 POC CHECKS PASSED");
    println!("Save this terminal output together with `rustc -Vv` and `cargo -V`.");
}
