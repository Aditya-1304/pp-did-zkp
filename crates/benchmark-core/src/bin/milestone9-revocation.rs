use std::{
    fs::{self, File},
    io::{BufWriter, Write},
    path::{Path, PathBuf},
    process::Command,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use benchmark_core::{DistributionSummary, summarize_u64};

use clap::Parser;

use credential_profiles::{
    education::{self, EducationCredentialData},
    employment_income::{self, EmploymentIncomeCredentialData},
};

use crypto_adapter::{
    BbsCredential, BbsIssuerPublic, BbsIssuerSecretState, HolderLinkSecret, blind_issue_education,
    blind_issue_employment, bootstrap_education_issuer, bootstrap_employment_issuer,
    compile_presentation_schema, create_compound_presentation,
    create_revocation_checked_presentation, current_revocation_accumulator,
    decode_presentation_bounded, finalize_blind_credential, prepare_education_blind_request,
    prepare_employment_blind_request, refresh_credential_revocation_witness, revoke_revocation_id,
    verify_decoded_presentation, verify_revocation_checked_presentation,
};

use domain_model::{
    Audience, CredentialProfileId, Did, EducationPolicyV1, EmploymentPolicyV1,
    IssuerDefinitionDigest, PolicyId, PolicyVersion, ProofProfileId, RequestId, RequestNonce,
    RequestVersion, RevocationStateEnvelopeV1, RevocationStateSignatureV1, RevocationStateV1,
    VerificationMethodId, VerificationPolicyV1, VerificationRequestV1, VerifierContextV1,
};

use serde::Serialize;

use sha2::{Digest, Sha256};

const VERIFICATION_DAY: i64 = 20_700;

#[derive(Debug, Parser)]
#[command(
    name = "milestone9-revocation",
    about = "Milestone-9 B5/B7 revocation overhead benchmark"
)]
struct Cli {
    #[arg(long)]
    output_dir: PathBuf,

    #[arg(long, default_value_t = 5)]
    warmups: usize,

    #[arg(long, default_value_t = 100)]
    samples: usize,

    #[arg(long, default_value_t = 3)]
    repeats: usize,

    #[arg(long)]
    reduced_sample_reason: Option<String>,
}

#[derive(Debug, Serialize)]
struct Environment {
    version: String,

    captured_at_unix_seconds: u64,

    rust_version: String,

    cargo_version: String,

    git_sha: String,

    git_dirty: bool,

    backend_revision: String,

    build_profile: String,

    warmups: usize,

    samples: usize,

    repeats: usize,

    reduced_sample_reason: Option<String>,
}

#[derive(Debug)]
struct Sample {
    run: usize,

    iteration: usize,

    b5_prove_us: u64,

    b7_prove_us: u64,

    b5_verify_us: u64,

    b7_verify_us: u64,

    b5_bytes: u64,

    b7_bytes: u64,

    witness_update_us: u64,
}

#[derive(Debug, Serialize)]
struct Summary {
    version: String,

    samples: usize,

    b5_prove_us: DistributionSummary,

    b7_prove_us: DistributionSummary,

    b5_verify_us: DistributionSummary,

    b7_verify_us: DistributionSummary,

    b5_bytes: DistributionSummary,

    b7_bytes: DistributionSummary,

    witness_update_us: DistributionSummary,

    median_prove_overhead_us: f64,

    median_verify_overhead_us: f64,

    median_proof_size_overhead_bytes: f64,
}

struct Fixture {
    education_public: BbsIssuerPublic,

    employment_public: BbsIssuerPublic,

    education: BbsCredential,

    employment: BbsCredential,

    education_state: RevocationStateEnvelopeV1,

    employment_state: RevocationStateEnvelopeV1,

    education_pre_revocation_state: Vec<u8>,

    education_pre_revocation_credential: Vec<u8>,

    sacrificial_revocation_id: String,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("milestone-9 benchmark failed: {error}");

        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    validate_cli(&cli)?;

    if cfg!(debug_assertions) {
        return Err("Milestone-9 final benchmarks require --release".into());
    }

    if cli.output_dir.exists() {
        return Err(format!(
            "output directory already exists: {}",
            cli.output_dir.display(),
        )
        .into());
    }

    fs::create_dir_all(&cli.output_dir)?;

    let environment = capture_environment(&cli)?;

    fs::write(
        cli.output_dir.join("environment.json"),
        serde_json::to_vec_pretty(&environment)?,
    )?;

    let mut csv = BufWriter::new(File::create(cli.output_dir.join("revocation_samples.csv"))?);

    writeln!(
        csv,
        "run,iteration,b5_prove_us,b7_prove_us,b5_verify_us,b7_verify_us,b5_bytes,b7_bytes,witness_update_us,success"
    )?;

    let mut all_samples = Vec::new();

    for run in 0..cli.repeats {
        let fixture = build_fixture(run)?;

        // Warm the complete measurement paths.
        for warmup in 0..cli.warmups {
            let request = request(run, usize::MAX - warmup)?;

            benchmark_once(&fixture, &request)?;
        }

        for iteration in 0..cli.samples {
            let request = request(run, iteration)?;

            let sample = benchmark_sample(run, iteration, &fixture, &request)?;

            writeln!(
                csv,
                "{},{},{},{},{},{},{},{},{},true",
                sample.run,
                sample.iteration,
                sample.b5_prove_us,
                sample.b7_prove_us,
                sample.b5_verify_us,
                sample.b7_verify_us,
                sample.b5_bytes,
                sample.b7_bytes,
                sample.witness_update_us,
            )?;

            // Raw evidence is written immediately.
            csv.flush()?;

            all_samples.push(sample);
        }
    }

    let summary = summarize(&all_samples);

    fs::write(
        cli.output_dir.join("revocation_summary.json"),
        serde_json::to_vec_pretty(&summary)?,
    )?;

    println!(
        "Milestone-9 benchmark completed: {}",
        cli.output_dir.display(),
    );

    Ok(())
}

fn validate_cli(cli: &Cli) -> Result<(), Box<dyn std::error::Error>> {
    if cli.warmups < 5 {
        return Err("at least five warmups are required".into());
    }

    if cli.repeats < 3 {
        return Err("at least three complete repetitions are required".into());
    }

    if cli.samples == 0 {
        return Err("sample count must be greater than zero".into());
    }

    if cli.samples < 100
        && cli
            .reduced_sample_reason
            .as_deref()
            .is_none_or(|value| value.trim().is_empty())
    {
        return Err("fewer than 100 samples requires --reduced-sample-reason".into());
    }

    Ok(())
}

fn build_fixture(run: usize) -> Result<Fixture, Box<dyn std::error::Error>> {
    let (education_public, mut education_issuer) = bootstrap_education_issuer()?;

    let (employment_public, mut employment_issuer) = bootstrap_employment_issuer()?;

    let holder = HolderLinkSecret::generate();

    let mut education = issue_education(
        &education_public,
        &mut education_issuer,
        &holder,
        &revocation_id("EDUA", run as u64),
    )?;

    let employment = issue_employment(
        &employment_public,
        &mut employment_issuer,
        &holder,
        &revocation_id("EMPA", run as u64),
    )?;

    let sacrificial_revocation_id = revocation_id("EDUB", run as u64);

    let other_holder = HolderLinkSecret::generate();

    let _sacrificial = issue_education(
        &education_public,
        &mut education_issuer,
        &other_holder,
        &sacrificial_revocation_id,
    )?;

    // Capture exactly the pre-revocation state used for
    // witness-update benchmarks.
    let education_pre_revocation_state = education_issuer.to_versioned_json()?;

    let education_pre_revocation_credential = education.to_json_vec()?;

    revoke_revocation_id(&mut education_issuer, &sacrificial_revocation_id)?;

    // Education remains active but its witness became stale.
    refresh_credential_revocation_witness(&mut education, &education_issuer)?;

    let education_state = state(
        definition_digest(0x11),
        1,
        current_revocation_accumulator(&education_issuer),
        "university",
    )?;

    let employment_state = state(
        definition_digest(0x22),
        0,
        current_revocation_accumulator(&employment_issuer),
        "employer",
    )?;

    // Acceptance preflight: active refreshed credential must
    // satisfy B7 before benchmark measurements begin.
    let preflight_request = request(run, usize::MAX - 10_000)?;

    let preflight = create_revocation_checked_presentation(
        &education,
        &employment,
        &education_public,
        &employment_public,
        &preflight_request,
        &education_state,
        &employment_state,
    )?;

    verify_revocation_checked_presentation(
        &preflight,
        &education_public,
        &employment_public,
        &preflight_request,
        &education_state,
        &employment_state,
    )?;

    Ok(Fixture {
        education_public,

        employment_public,

        education,

        employment,

        education_state,

        employment_state,

        education_pre_revocation_state,

        education_pre_revocation_credential,

        sacrificial_revocation_id,
    })
}

fn benchmark_once(
    fixture: &Fixture,
    request: &VerificationRequestV1,
) -> Result<(), Box<dyn std::error::Error>> {
    let b5 = create_compound_presentation(
        &fixture.education,
        &fixture.employment,
        &fixture.education_public,
        &fixture.employment_public,
        request,
    )?;

    verify_b5(&b5, fixture, request)?;

    let b7 = create_revocation_checked_presentation(
        &fixture.education,
        &fixture.employment,
        &fixture.education_public,
        &fixture.employment_public,
        request,
        &fixture.education_state,
        &fixture.employment_state,
    )?;

    verify_revocation_checked_presentation(
        &b7,
        &fixture.education_public,
        &fixture.employment_public,
        request,
        &fixture.education_state,
        &fixture.employment_state,
    )?;

    let (mut restored_issuer, mut restored_credential) = restored_pre_revocation(fixture)?;

    revoke_revocation_id(&mut restored_issuer, &fixture.sacrificial_revocation_id)?;

    refresh_credential_revocation_witness(&mut restored_credential, &restored_issuer)?;

    Ok(())
}

fn benchmark_sample(
    run: usize,
    iteration: usize,
    fixture: &Fixture,
    request: &VerificationRequestV1,
) -> Result<Sample, Box<dyn std::error::Error>> {
    let started = Instant::now();

    let b5 = create_compound_presentation(
        &fixture.education,
        &fixture.employment,
        &fixture.education_public,
        &fixture.employment_public,
        request,
    )?;

    let b5_prove_us = micros(started.elapsed());

    let started = Instant::now();

    let b7 = create_revocation_checked_presentation(
        &fixture.education,
        &fixture.employment,
        &fixture.education_public,
        &fixture.employment_public,
        request,
        &fixture.education_state,
        &fixture.employment_state,
    )?;

    let b7_prove_us = micros(started.elapsed());

    let started = Instant::now();

    verify_b5(&b5, fixture, request)?;

    let b5_verify_us = micros(started.elapsed());

    let started = Instant::now();

    verify_revocation_checked_presentation(
        &b7,
        &fixture.education_public,
        &fixture.employment_public,
        request,
        &fixture.education_state,
        &fixture.employment_state,
    )?;

    let b7_verify_us = micros(started.elapsed());

    let b5_bytes = u64::try_from(protocol::decode_base64url_no_pad("b5", &b5)?.len())?;

    let b7_bytes = u64::try_from(protocol::decode_base64url_no_pad("b7", &b7)?.len())?;

    let (mut restored_issuer, mut restored_credential) = restored_pre_revocation(fixture)?;

    // Revocation itself is not part of witness-update timing.
    revoke_revocation_id(&mut restored_issuer, &fixture.sacrificial_revocation_id)?;

    let started = Instant::now();

    refresh_credential_revocation_witness(&mut restored_credential, &restored_issuer)?;

    let witness_update_us = micros(started.elapsed());

    Ok(Sample {
        run,

        iteration,

        b5_prove_us,

        b7_prove_us,

        b5_verify_us,

        b7_verify_us,

        b5_bytes,

        b7_bytes,

        witness_update_us,
    })
}

fn restored_pre_revocation(
    fixture: &Fixture,
) -> Result<(BbsIssuerSecretState, BbsCredential), Box<dyn std::error::Error>> {
    let issuer = BbsIssuerSecretState::from_versioned_json(
        &fixture.education_pre_revocation_state,
        &fixture.education_public,
    )?;

    let credential = BbsCredential::from_json_slice(&fixture.education_pre_revocation_credential)?;

    Ok((issuer, credential))
}

fn verify_b5(
    encoded: &str,
    fixture: &Fixture,
    request: &VerificationRequestV1,
) -> Result<(), Box<dyn std::error::Error>> {
    let schema = compile_presentation_schema(
        &fixture.education_public,
        &fixture.employment_public,
        request,
    )?;

    let decoded = decode_presentation_bounded(
        protocol::constants::PRESENTATION_ENVELOPE_VERSION,
        protocol::constants::PROOF_PROFILE,
        encoded,
        &schema,
    )?;

    verify_decoded_presentation(&decoded, &schema, request)?;

    Ok(())
}

fn issue_education(
    public: &BbsIssuerPublic,
    issuer: &mut BbsIssuerSecretState,
    holder: &HolderLinkSecret,
    revocation_id: &str,
) -> Result<BbsCredential, Box<dyn std::error::Error>> {
    let prepared = prepare_education_blind_request(public, holder)?;

    let (request, continuation) = prepared.into_parts();

    let response = blind_issue_education(
        issuer,
        &request,
        revocation_id,
        &EducationCredentialData {
            isced_level: 6,

            degree_name: "B.Tech".to_owned(),

            field_of_study: "Computer Engineering".to_owned(),

            graduation_day: VERIFICATION_DAY - 400,

            valid_from_day: VERIFICATION_DAY - 30,

            valid_until_day: VERIFICATION_DAY + 365,
        },
    )?;

    Ok(finalize_blind_credential(&response, continuation)?)
}

fn issue_employment(
    public: &BbsIssuerPublic,
    issuer: &mut BbsIssuerSecretState,
    holder: &HolderLinkSecret,
    revocation_id: &str,
) -> Result<BbsCredential, Box<dyn std::error::Error>> {
    let prepared = prepare_employment_blind_request(public, holder)?;

    let (request, continuation) = prepared.into_parts();

    let response = blind_issue_employment(
        issuer,
        &request,
        revocation_id,
        &EmploymentIncomeCredentialData {
            annual_income_inr: 1_200_000,

            employment_start_day: VERIFICATION_DAY - 100,

            valid_from_day: VERIFICATION_DAY - 30,

            valid_until_day: VERIFICATION_DAY + 365,
        },
    )?;

    Ok(finalize_blind_credential(&response, continuation)?)
}

fn request(
    run: usize,
    iteration: usize,
) -> Result<VerificationRequestV1, Box<dyn std::error::Error>> {
    let mut hasher = Sha256::new();

    hasher.update(b"PPDIDZKP-M9-BENCHMARK-NONCE-V1\0");

    hasher.update(run.to_be_bytes());

    hasher.update(iteration.to_be_bytes());

    let nonce: [u8; 32] = hasher.finalize().into();

    Ok(VerificationRequestV1 {
        version: RequestVersion::new(protocol::constants::REQUEST_VERSION)?,

        request_id: RequestId::new(format!("m9-r{run}-i{iteration}"))?,

        verifier: VerifierContextV1 {
            did: Did::new("did:web:benchmark-verifier.example")?,

            audience: Audience::new("https://benchmark-verifier.example")?,
        },

        created_at: VERIFICATION_DAY * 86_400,

        expires_at: VERIFICATION_DAY * 86_400 + 300,

        verification_day: VERIFICATION_DAY,

        nonce: RequestNonce::new(protocol::encode_request_nonce(&nonce))?,

        proof_profile: ProofProfileId::new(protocol::constants::PROOF_PROFILE)?,

        policy: VerificationPolicyV1 {
            policy_id: PolicyId::new("employment-eligibility-v1")?,

            policy_version: PolicyVersion::new(1),

            education: EducationPolicyV1 {
                credential_profile: CredentialProfileId::new(education::PROFILE_ID)?,

                accepted_definition_digests: vec![definition_digest(0x11)],

                minimum_isced_level: 6,

                maximum_isced_level: 8,
            },

            employment: EmploymentPolicyV1 {
                credential_profile: CredentialProfileId::new(employment_income::PROFILE_ID)?,

                accepted_definition_digests: vec![definition_digest(0x22)],

                minimum_annual_income_inr: 800_000,
            },

            require_same_holder_binding: true,

            require_current_validity: true,
        },
    })
}

fn state(
    digest: IssuerDefinitionDigest,
    sequence_number: i64,
    accumulator: String,
    label: &str,
) -> Result<RevocationStateEnvelopeV1, Box<dyn std::error::Error>> {
    let body = RevocationStateV1 {
        version: protocol::constants::REVOCATION_STATE_VERSION.to_owned(),

        issuer_definition_digest: digest,

        sequence_number,

        updated_at: VERIFICATION_DAY * 86_400,

        accumulator,

        signature_verification_method: VerificationMethodId::new(format!(
            "did:web:{label}.example#credential-definition-key"
        ))?,
    };

    let digest = protocol::revocation_state_digest(&body)?;

    Ok(RevocationStateEnvelopeV1 {
        state: body,

        state_digest: digest.to_base64url(),

        signature: RevocationStateSignatureV1 {
            algorithm: protocol::constants::SERVICE_SIGNATURE_ALGORITHM.to_owned(),

            value: protocol::encode_base64url_no_pad(&[0_u8; 64]),
        },
    })
}

fn summarize(samples: &[Sample]) -> Summary {
    let b5_prove = samples
        .iter()
        .map(|value| value.b5_prove_us)
        .collect::<Vec<_>>();

    let b7_prove = samples
        .iter()
        .map(|value| value.b7_prove_us)
        .collect::<Vec<_>>();

    let b5_verify = samples
        .iter()
        .map(|value| value.b5_verify_us)
        .collect::<Vec<_>>();

    let b7_verify = samples
        .iter()
        .map(|value| value.b7_verify_us)
        .collect::<Vec<_>>();

    let b5_bytes = samples
        .iter()
        .map(|value| value.b5_bytes)
        .collect::<Vec<_>>();

    let b7_bytes = samples
        .iter()
        .map(|value| value.b7_bytes)
        .collect::<Vec<_>>();

    let witness = samples
        .iter()
        .map(|value| value.witness_update_us)
        .collect::<Vec<_>>();

    let b5_prove_summary = summarize_u64(&b5_prove);

    let b7_prove_summary = summarize_u64(&b7_prove);

    let b5_verify_summary = summarize_u64(&b5_verify);

    let b7_verify_summary = summarize_u64(&b7_verify);

    let b5_bytes_summary = summarize_u64(&b5_bytes);

    let b7_bytes_summary = summarize_u64(&b7_bytes);

    Summary {
        version: "PPDIDZKP-M9-BENCHMARK-SUMMARY-V1".to_owned(),

        samples: samples.len(),

        median_prove_overhead_us: b7_prove_summary.median - b5_prove_summary.median,

        median_verify_overhead_us: b7_verify_summary.median - b5_verify_summary.median,

        median_proof_size_overhead_bytes: b7_bytes_summary.median - b5_bytes_summary.median,

        b5_prove_us: b5_prove_summary,

        b7_prove_us: b7_prove_summary,

        b5_verify_us: b5_verify_summary,

        b7_verify_us: b7_verify_summary,

        b5_bytes: b5_bytes_summary,

        b7_bytes: b7_bytes_summary,

        witness_update_us: summarize_u64(&witness),
    }
}

fn definition_digest(byte: u8) -> IssuerDefinitionDigest {
    IssuerDefinitionDigest::new(protocol::encode_issuer_definition_digest(&[byte; 32])).unwrap()
}

fn revocation_id(prefix: &str, counter: u64) -> String {
    format!("{prefix}{counter:012}")
}

fn micros(duration: std::time::Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}

fn capture_environment(cli: &Cli) -> Result<Environment, Box<dyn std::error::Error>> {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();

    let git_sha = command(workspace, "git", &["rev-parse", "HEAD"])?;

    let status = command(workspace, "git", &["status", "--porcelain"])?;

    Ok(Environment {
        version: "PPDIDZKP-M9-BENCHMARK-ENVIRONMENT-V1".to_owned(),

        captured_at_unix_seconds: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),

        rust_version: command(workspace, "rustc", &["-V"])?,

        cargo_version: command(workspace, "cargo", &["-V"])?,

        git_sha,

        git_dirty: !status.is_empty(),

        backend_revision: protocol::constants::CREDX_GIT_REVISION.to_owned(),

        build_profile: "release".to_owned(),

        warmups: cli.warmups,

        samples: cli.samples,

        repeats: cli.repeats,

        reduced_sample_reason: cli.reduced_sample_reason.clone(),
    })
}

fn command(
    workspace: &Path,
    command: &str,
    args: &[&str],
) -> Result<String, Box<dyn std::error::Error>> {
    let output = Command::new(command)
        .current_dir(workspace)
        .args(args)
        .output()?;

    if !output.status.success() {
        return Err(format!("{command} command failed").into());
    }

    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}
