use std::{
    fs::{self, File},
    io::{BufWriter, Write},
    path::{Path, PathBuf},
};

use serde::Serialize;

use crate::{BenchmarkEnvironment, BenchmarkError, DistributionSummary};

#[derive(Clone, Debug)]
pub struct ScenarioSample {
    pub scenario: String,

    pub run: usize,

    pub iteration: usize,

    pub prove_us: u64,

    pub verify_us: u64,

    pub wire_bytes: usize,

    pub serialized_payload_bytes: usize,

    pub prove_peak_rss_kib: Option<u64>,

    pub verify_peak_rss_kib: Option<u64>,

    pub prove_rss_delta_kib: Option<u64>,

    pub verify_rss_delta_kib: Option<u64>,

    pub end_to_end_us: u64,

    pub attributes_disclosed: usize,

    pub disclosed_attributes: String,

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

    pub disclosed_attributes: String,

    pub attributes_disclosed: usize,

    pub prove_us: DistributionSummary,

    pub verify_us: DistributionSummary,

    pub end_to_end_us: DistributionSummary,

    pub wire_bytes: DistributionSummary,

    pub serialized_payload_bytes: DistributionSummary,

    pub prove_peak_rss_kib: Option<DistributionSummary>,

    pub verify_peak_rss_kib: Option<DistributionSummary>,
}

#[derive(Debug, Serialize)]
pub struct IssuanceSummary {
    pub profile: String,

    pub blind_request_us: DistributionSummary,

    pub blind_sign_us: DistributionSummary,

    pub finalize_us: DistributionSummary,
}

#[derive(Debug, Serialize)]
pub struct DidResolutionSummary {
    pub target: String,

    pub cache_state: String,

    pub latency_us: DistributionSummary,
}

#[derive(Debug, Serialize)]
pub struct BenchmarkSummary {
    pub version: String,

    pub scenario_summaries: Vec<ScenarioSummary>,

    pub issuance_summaries: Vec<IssuanceSummary>,

    pub did_resolution_summaries: Vec<DidResolutionSummary>,

    pub wallet_unlock_us: DistributionSummary,

    pub b7_status: String,
}

pub struct RawOutput {
    scenario: BufWriter<File>,

    issuance: BufWriter<File>,

    did: BufWriter<File>,

    wallet: BufWriter<File>,

    output_dir: PathBuf,
}

impl RawOutput {
    pub fn create(output_dir: &Path) -> Result<Self, BenchmarkError> {
        if output_dir.exists() {
            return Err(BenchmarkError::OutputDirectoryExists(
                output_dir.to_path_buf(),
            ));
        }

        fs::create_dir_all(output_dir)?;

        let mut scenario = BufWriter::new(File::create(output_dir.join("scenario_samples.csv"))?);

        let mut issuance = BufWriter::new(File::create(output_dir.join("issuance_samples.csv"))?);

        let mut did = BufWriter::new(File::create(output_dir.join("did_resolution_samples.csv"))?);

        let mut wallet =
            BufWriter::new(File::create(output_dir.join("wallet_unlock_samples.csv"))?);

        writeln!(
            scenario,
            "scenario,run,iteration,rust_version,project_git_sha,backend_revision,cpu_model,prove_us,verify_us,wire_bytes,serialized_payload_bytes,peak_rss_kib,prove_peak_rss_kib,verify_peak_rss_kib,prove_rss_delta_kib,verify_rss_delta_kib,issuer_resolution_us,wallet_decrypt_us,end_to_end_us,attributes_disclosed,disclosed_attributes,success"
        )?;

        writeln!(
            issuance,
            "profile,run,iteration,blind_request_us,blind_sign_us,finalize_us,success"
        )?;

        writeln!(did, "target,cache_state,run,iteration,latency_us,success")?;

        writeln!(wallet, "run,iteration,unlock_us,success")?;

        Ok(Self {
            scenario,
            issuance,
            did,
            wallet,
            output_dir: output_dir.to_path_buf(),
        })
    }

    pub fn write_environment(
        &self,
        environment: &BenchmarkEnvironment,
    ) -> Result<(), BenchmarkError> {
        write_json(&self.output_dir.join("environment.json"), environment)
    }

    pub fn scenario(
        &mut self,
        sample: &ScenarioSample,
        environment: &BenchmarkEnvironment,
    ) -> Result<(), BenchmarkError> {
        let peak = max_optional(sample.prove_peak_rss_kib, sample.verify_peak_rss_kib);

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

    pub fn issuance(&mut self, sample: &IssuanceSample) -> Result<(), BenchmarkError> {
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

    pub fn did(&mut self, sample: &DidResolutionSample) -> Result<(), BenchmarkError> {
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

    pub fn wallet(&mut self, sample: &WalletUnlockSample) -> Result<(), BenchmarkError> {
        writeln!(
            self.wallet,
            "{},{},{},{}",
            sample.run, sample.iteration, sample.unlock_us, sample.success,
        )?;

        self.wallet.flush()?;

        Ok(())
    }

    pub fn write_summary(&self, summary: &BenchmarkSummary) -> Result<(), BenchmarkError> {
        write_json(&self.output_dir.join("summary.json"), summary)
    }
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), BenchmarkError> {
    let encoded = serde_json::to_vec_pretty(value)?;

    fs::write(path, encoded)?;

    Ok(())
}

fn optional(value: Option<u64>) -> String {
    value.map(|value| value.to_string()).unwrap_or_default()
}

fn max_optional(first: Option<u64>, second: Option<u64>) -> Option<u64> {
    match (first, second) {
        (Some(first), Some(second)) => Some(first.max(second)),

        (Some(value), None) | (None, Some(value)) => Some(value),

        (None, None) => None,
    }
}

fn csv(value: &str) -> String {
    if value.contains(',') || value.contains('"') || value.contains('\n') || value.contains('\r') {
        format!("\"{}\"", value.replace('"', "\"\"",),)
    } else {
        value.to_owned()
    }
}
