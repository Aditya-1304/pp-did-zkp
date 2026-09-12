use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use credential_profiles::{
    education::EducationCredentialData, employment_income::EmploymentIncomeCredentialData,
};

use crypto_adapter::{
    BbsIssuerSecretState, HolderLinkSecret, blind_issue_education, blind_issue_employment,
    bootstrap_education_issuer, bootstrap_employment_issuer, finalize_blind_credential,
    prepare_education_blind_request, prepare_employment_blind_request,
};

use wallet_core::WalletCore;

use crate::{
    BenchmarkEnvironment, BenchmarkError, BenchmarkScenario, BenchmarkSummary, DidResolutionSample,
    DidResolutionSummary, DistributionSummary, IssuanceSample, IssuanceSummary, RawOutput,
    ScenarioSample, ScenarioSummary, WalletUnlockSample,
    baselines::{
        TempDirectory, build_crypto_fixture, create_scenario_artifact, make_request, revocation_id,
        verify_scenario_artifact,
    },
    capture_environment,
    did_benchmark::benchmark_did_resolution,
    metrics::summarize_u64,
    rss::{duration_us, measure_with_rss},
};

const WALLET_BENCHMARK_PASSWORD: &str = "ppdidzkp-m8-wallet-benchmark-password";

#[derive(Clone, Debug)]
pub struct BenchmarkConfig {
    pub output_dir: PathBuf,

    pub warmups: usize,

    pub samples: usize,

    pub repeats: usize,

    pub rss_sample_interval_us: u64,

    pub reduced_sample_reason: Option<String>,

    pub external_did_web: Option<String>,
}

impl BenchmarkConfig {
    pub fn validate(&self) -> Result<(), BenchmarkError> {
        if self.warmups < 5 {
            return Err(BenchmarkError::InvalidConfiguration(
                "at least 5 warmups are required".to_owned(),
            ));
        }

        if self.samples == 0 {
            return Err(BenchmarkError::InvalidConfiguration(
                "sample count must be greater than zero".to_owned(),
            ));
        }

        if self.samples < 100
            && self
                .reduced_sample_reason
                .as_deref()
                .is_none_or(|value| value.trim().is_empty())
        {
            return Err(BenchmarkError::InvalidConfiguration(
                "fewer than 100 samples requires --reduced-sample-reason".to_owned(),
            ));
        }

        if self.repeats < 3 {
            return Err(BenchmarkError::InvalidConfiguration(
                "at least 3 complete benchmark repetitions are required".to_owned(),
            ));
        }

        if self.rss_sample_interval_us == 0 {
            return Err(BenchmarkError::InvalidConfiguration(
                "RSS sampling interval must be greater than zero".to_owned(),
            ));
        }

        Ok(())
    }
}

pub async fn run(config: BenchmarkConfig) -> Result<(), BenchmarkError> {
    config.validate()?;

    if cfg!(debug_assertions) {
        return Err(BenchmarkError::ReleaseBuildRequired);
    }

    let workspace_root = workspace_root();

    let environment = capture_environment(&workspace_root, &config)?;

    let mut output = RawOutput::create(&config.output_dir)?;

    // Environment is committed before measurements so
    // even a partial benchmark run remains attributable.
    output.write_environment(&environment)?;

    let verification_day = current_verification_day()?;

    let mut issuance_samples = Vec::new();

    benchmark_issuance(
        &config,
        verification_day,
        &mut output,
        &mut issuance_samples,
    )?;

    let mut wallet_samples = Vec::new();

    benchmark_wallet_unlock(&config, &mut output, &mut wallet_samples)?;

    let mut did_samples = Vec::new();

    benchmark_did_resolution(&config, &mut output, &mut did_samples).await?;

    let mut scenario_samples = Vec::new();

    benchmark_scenarios(
        &config,
        &environment,
        verification_day,
        &mut output,
        &mut scenario_samples,
    )?;

    let summary = create_summary(
        &scenario_samples,
        &issuance_samples,
        &did_samples,
        &wallet_samples,
    );

    output.write_summary(&summary)?;

    Ok(())
}

fn benchmark_scenarios(
    config: &BenchmarkConfig,
    environment: &BenchmarkEnvironment,
    verification_day: i64,
    output: &mut RawOutput,
    all_samples: &mut Vec<ScenarioSample>,
) -> Result<(), BenchmarkError> {
    let rss_interval = Duration::from_micros(config.rss_sample_interval_us);

    for run in 0..config.repeats {
        let fixture = build_crypto_fixture(verification_day, run)?;

        for scenario in BenchmarkScenario::ALL {
            for warmup in 0..config.warmups {
                let request = make_request(run, usize::MAX - warmup, verification_day)?;

                let artifact = create_scenario_artifact(scenario, &fixture, &request)?;

                verify_scenario_artifact(scenario, &artifact, &fixture, &request)?;
            }

            for iteration in 0..config.samples {
                // The same request is used for the holder-side
                // construction and verifier-side verification.
                // Request setup itself is outside the timed region.
                let request = make_request(run, iteration, verification_day)?;

                let proving = measure_with_rss(rss_interval, || {
                    create_scenario_artifact(scenario, &fixture, &request)
                });

                let artifact = proving.value?;

                let wire_bytes = artifact.wire_bytes();

                let serialized_payload_bytes = artifact.serialized_payload_bytes()?;

                let verifying = measure_with_rss(rss_interval, || {
                    verify_scenario_artifact(scenario, &artifact, &fixture, &request)
                });

                verifying.value?;

                // The in-process end-to-end comparison is the
                // measured holder artifact construction plus
                // verifier processing. DID network resolution and
                // wallet KDF are benchmarked separately, as required
                // by the frozen methodology.
                let end_to_end_us = proving.elapsed_us.saturating_add(verifying.elapsed_us);

                let sample = ScenarioSample {
                    scenario: scenario.id().to_owned(),

                    run,

                    iteration,

                    prove_us: proving.elapsed_us,

                    verify_us: verifying.elapsed_us,

                    wire_bytes,

                    serialized_payload_bytes,

                    prove_peak_rss_kib: proving.peak_rss_kib,

                    verify_peak_rss_kib: verifying.peak_rss_kib,

                    prove_rss_delta_kib: proving.rss_delta_kib,

                    verify_rss_delta_kib: verifying.rss_delta_kib,

                    end_to_end_us,

                    attributes_disclosed: scenario.disclosed_count(),

                    disclosed_attributes: scenario.disclosed_names(),

                    success: true,
                };

                output.scenario(&sample, environment)?;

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
    samples: &mut Vec<IssuanceSample>,
) -> Result<(), BenchmarkError> {
    for run in 0..config.repeats {
        benchmark_education_issuance(config, verification_day, run, output, samples)?;

        benchmark_employment_issuance(config, verification_day, run, output, samples)?;
    }

    Ok(())
}

fn benchmark_education_issuance(
    config: &BenchmarkConfig,
    verification_day: i64,
    run: usize,
    output: &mut RawOutput,
    samples: &mut Vec<IssuanceSample>,
) -> Result<(), BenchmarkError> {
    let (public, issuer) = bootstrap_education_issuer()?;

    let original_state = issuer.to_versioned_json()?;

    for warmup in 0..config.warmups {
        let mut issuer = BbsIssuerSecretState::from_versioned_json(&original_state, &public)?;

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
        let mut issuer = BbsIssuerSecretState::from_versioned_json(&original_state, &public)?;

        let sample = measure_education_issuance_once(
            verification_day,
            run,
            iteration,
            &public,
            &mut issuer,
        )?;

        output.issuance(&sample)?;

        samples.push(sample);
    }

    Ok(())
}

fn benchmark_employment_issuance(
    config: &BenchmarkConfig,
    verification_day: i64,
    run: usize,
    output: &mut RawOutput,
    samples: &mut Vec<IssuanceSample>,
) -> Result<(), BenchmarkError> {
    let (public, issuer) = bootstrap_employment_issuer()?;

    let original_state = issuer.to_versioned_json()?;

    for warmup in 0..config.warmups {
        let mut issuer = BbsIssuerSecretState::from_versioned_json(&original_state, &public)?;

        run_employment_issuance_once(
            verification_day,
            run,
            usize::MAX - warmup,
            &public,
            &mut issuer,
        )?;
    }

    for iteration in 0..config.samples {
        let mut issuer = BbsIssuerSecretState::from_versioned_json(&original_state, &public)?;

        let sample = measure_employment_issuance_once(
            verification_day,
            run,
            iteration,
            &public,
            &mut issuer,
        )?;

        output.issuance(&sample)?;

        samples.push(sample);
    }

    Ok(())
}

fn run_education_issuance_once(
    verification_day: i64,
    run: usize,
    iteration: usize,
    public: &crypto_adapter::BbsIssuerPublic,
    issuer: &mut BbsIssuerSecretState,
) -> Result<(), BenchmarkError> {
    let holder = HolderLinkSecret::generate();

    let prepared = prepare_education_blind_request(public, &holder)?;

    let (request, continuation) = prepared.into_parts();

    let response = blind_issue_education(
        issuer,
        &request,
        &revocation_id("EDU1", sample_counter(run, iteration)),
        &EducationCredentialData {
            isced_level: 6,

            degree_name: "B.Tech".to_owned(),

            field_of_study: "Computer Engineering".to_owned(),

            graduation_day: verification_day - 400,

            valid_from_day: verification_day - 30,

            valid_until_day: verification_day + 365,
        },
    )?;

    finalize_blind_credential(&response, continuation)?;

    Ok(())
}

fn run_employment_issuance_once(
    verification_day: i64,
    run: usize,
    iteration: usize,
    public: &crypto_adapter::BbsIssuerPublic,
    issuer: &mut BbsIssuerSecretState,
) -> Result<(), BenchmarkError> {
    let holder = HolderLinkSecret::generate();

    let prepared = prepare_employment_blind_request(public, &holder)?;

    let (request, continuation) = prepared.into_parts();

    let response = blind_issue_employment(
        issuer,
        &request,
        &revocation_id("EMP1", sample_counter(run, iteration)),
        &EmploymentIncomeCredentialData {
            annual_income_inr: 1_200_000,

            employment_start_day: verification_day - 100,

            valid_from_day: verification_day - 30,

            valid_until_day: verification_day + 365,
        },
    )?;

    finalize_blind_credential(&response, continuation)?;

    Ok(())
}

fn measure_education_issuance_once(
    verification_day: i64,
    run: usize,
    iteration: usize,
    public: &crypto_adapter::BbsIssuerPublic,
    issuer: &mut BbsIssuerSecretState,
) -> Result<IssuanceSample, BenchmarkError> {
    let holder = HolderLinkSecret::generate();

    let started = Instant::now();

    let prepared = prepare_education_blind_request(public, &holder)?;

    let blind_request_us = duration_us(started.elapsed());

    let (request, continuation) = prepared.into_parts();

    let started = Instant::now();

    let response = blind_issue_education(
        issuer,
        &request,
        &revocation_id("EDU2", sample_counter(run, iteration)),
        &EducationCredentialData {
            isced_level: 6,

            degree_name: "B.Tech".to_owned(),

            field_of_study: "Computer Engineering".to_owned(),

            graduation_day: verification_day - 400,

            valid_from_day: verification_day - 30,

            valid_until_day: verification_day + 365,
        },
    )?;

    let blind_sign_us = duration_us(started.elapsed());

    let started = Instant::now();

    finalize_blind_credential(&response, continuation)?;

    let finalize_us = duration_us(started.elapsed());

    Ok(IssuanceSample {
        profile: credential_profiles::education::PROFILE_ID.to_owned(),

        run,

        iteration,

        blind_request_us,

        blind_sign_us,

        finalize_us,

        success: true,
    })
}

fn measure_employment_issuance_once(
    verification_day: i64,
    run: usize,
    iteration: usize,
    public: &crypto_adapter::BbsIssuerPublic,
    issuer: &mut BbsIssuerSecretState,
) -> Result<IssuanceSample, BenchmarkError> {
    let holder = HolderLinkSecret::generate();

    let started = Instant::now();

    let prepared = prepare_employment_blind_request(public, &holder)?;

    let blind_request_us = duration_us(started.elapsed());

    let (request, continuation) = prepared.into_parts();

    let started = Instant::now();

    let response = blind_issue_employment(
        issuer,
        &request,
        &revocation_id("EMP2", sample_counter(run, iteration)),
        &EmploymentIncomeCredentialData {
            annual_income_inr: 1_200_000,

            employment_start_day: verification_day - 100,

            valid_from_day: verification_day - 30,

            valid_until_day: verification_day + 365,
        },
    )?;

    let blind_sign_us = duration_us(started.elapsed());

    let started = Instant::now();

    finalize_blind_credential(&response, continuation)?;

    let finalize_us = duration_us(started.elapsed());

    Ok(IssuanceSample {
        profile: credential_profiles::employment_income::PROFILE_ID.to_owned(),

        run,

        iteration,

        blind_request_us,

        blind_sign_us,

        finalize_us,

        success: true,
    })
}

fn benchmark_wallet_unlock(
    config: &BenchmarkConfig,
    output: &mut RawOutput,
    samples: &mut Vec<WalletUnlockSample>,
) -> Result<(), BenchmarkError> {
    for run in 0..config.repeats {
        let directory = TempDirectory::new("wallet-unlock")?;

        let database = directory.path().join("wallet.db");

        let wallet = WalletCore::create(&database, WALLET_BENCHMARK_PASSWORD)?;

        drop(wallet);

        for _ in 0..config.warmups {
            let mut wallet = WalletCore::open(&database)?;

            wallet.unlock(WALLET_BENCHMARK_PASSWORD)?;
        }

        for iteration in 0..config.samples {
            // Opening SQLite itself is outside the timed region.
            // The metric measures the password KDF + authenticated
            // vault-key check performed by unlock().
            let mut wallet = WalletCore::open(&database)?;

            let started = Instant::now();

            wallet.unlock(WALLET_BENCHMARK_PASSWORD)?;

            let unlock_us = duration_us(started.elapsed());

            let sample = WalletUnlockSample {
                run,

                iteration,

                unlock_us,

                success: true,
            };

            output.wallet(&sample)?;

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
    let mut scenario_summaries = Vec::new();

    for scenario in BenchmarkScenario::ALL {
        let rows = scenarios
            .iter()
            .filter(|sample| sample.scenario == scenario.id())
            .collect::<Vec<_>>();

        let prove = rows
            .iter()
            .map(|sample| sample.prove_us)
            .collect::<Vec<_>>();

        let verify = rows
            .iter()
            .map(|sample| sample.verify_us)
            .collect::<Vec<_>>();

        let e2e = rows
            .iter()
            .map(|sample| sample.end_to_end_us)
            .collect::<Vec<_>>();

        let wire = rows
            .iter()
            .map(|sample| sample.wire_bytes as u64)
            .collect::<Vec<_>>();

        let serialized = rows
            .iter()
            .map(|sample| sample.serialized_payload_bytes as u64)
            .collect::<Vec<_>>();

        let prove_rss = rows
            .iter()
            .filter_map(|sample| sample.prove_peak_rss_kib)
            .collect::<Vec<_>>();

        let verify_rss = rows
            .iter()
            .filter_map(|sample| sample.verify_peak_rss_kib)
            .collect::<Vec<_>>();

        scenario_summaries.push(ScenarioSummary {
            scenario: scenario.id().to_owned(),

            label: scenario.label().to_owned(),

            disclosed_attributes: scenario.disclosed_names(),

            attributes_disclosed: scenario.disclosed_count(),

            prove_us: summarize_u64(&prove),

            verify_us: summarize_u64(&verify),

            end_to_end_us: summarize_u64(&e2e),

            wire_bytes: summarize_u64(&wire),

            serialized_payload_bytes: summarize_u64(&serialized),

            prove_peak_rss_kib: summarize_optional(&prove_rss),

            verify_peak_rss_kib: summarize_optional(&verify_rss),
        });
    }

    let mut issuance_groups: BTreeMap<String, Vec<&IssuanceSample>> = BTreeMap::new();

    for sample in issuance {
        issuance_groups
            .entry(sample.profile.clone())
            .or_default()
            .push(sample);
    }

    let issuance_summaries = issuance_groups
        .into_iter()
        .map(|(profile, rows)| IssuanceSummary {
            profile,

            blind_request_us: summarize_u64(
                &rows
                    .iter()
                    .map(|row| row.blind_request_us)
                    .collect::<Vec<_>>(),
            ),

            blind_sign_us: summarize_u64(
                &rows.iter().map(|row| row.blind_sign_us).collect::<Vec<_>>(),
            ),

            finalize_us: summarize_u64(&rows.iter().map(|row| row.finalize_us).collect::<Vec<_>>()),
        })
        .collect();

    let mut did_groups: BTreeMap<(String, String), Vec<u64>> = BTreeMap::new();

    for sample in did {
        did_groups
            .entry((sample.target.clone(), sample.cache_state.clone()))
            .or_default()
            .push(sample.latency_us);
    }

    let did_resolution_summaries = did_groups
        .into_iter()
        .map(|((target, cache_state), values)| DidResolutionSummary {
            target,

            cache_state,

            latency_us: summarize_u64(&values),
        })
        .collect();

    let wallet_values = wallet
        .iter()
        .map(|sample| sample.unlock_us)
        .collect::<Vec<_>>();

    BenchmarkSummary {
        version: "PPDIDZKP-BENCHMARK-SUMMARY-V1".to_owned(),

        scenario_summaries,

        issuance_summaries,

        did_resolution_summaries,

        wallet_unlock_us: summarize_u64(&wallet_values),

        b7_status: "NOT_RUN_OPTIONAL_CORE_REVOCATION_NOT_IMPLEMENTED".to_owned(),
    }
}

fn summarize_optional(values: &[u64]) -> Option<DistributionSummary> {
    if values.is_empty() {
        None
    } else {
        Some(summarize_u64(values))
    }
}

fn sample_counter(run: usize, iteration: usize) -> u64 {
    let run = u64::try_from(run).unwrap_or(u64::MAX);

    let iteration = u64::try_from(iteration).unwrap_or(u64::MAX);

    run.saturating_mul(1_000_000)
        .saturating_add(iteration % 1_000_000)
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("benchmark-core must live under crates/")
        .parent()
        .expect("workspace root must contain crates/")
        .to_path_buf()
}

fn current_verification_day() -> Result<i64, BenchmarkError> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| BenchmarkError::Fixture("system clock is before UNIX epoch"))?
        .as_secs();

    let seconds = i64::try_from(seconds)
        .map_err(|_| BenchmarkError::Fixture("system clock cannot fit i64"))?;

    Ok(seconds.div_euclid(86_400))
}
