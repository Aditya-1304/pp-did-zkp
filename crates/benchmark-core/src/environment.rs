use std::{
    collections::BTreeSet,
    fs,
    path::Path,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

use serde::Serialize;

use sha2::{Digest, Sha256};

use wallet_core::wallet_kdf_parameters;

use crate::{BenchmarkConfig, BenchmarkError};

#[derive(Clone, Debug, Serialize)]
pub struct BenchmarkEnvironment {
    pub manifest_version: String,

    pub captured_at_unix_seconds: u64,

    pub cpu_model: String,

    pub physical_cores: Option<usize>,

    pub logical_cores: usize,

    pub ram_kib: Option<u64>,

    pub os_kernel: String,

    pub rust_version: String,

    pub rust_version_verbose: String,

    pub cargo_version: String,

    pub project_git_sha: String,

    pub project_git_dirty: bool,

    pub backend_revision: String,

    pub cargo_lock_sha256: String,

    pub build_profile: String,

    pub proof_serialization: String,

    pub presentation_transport: String,

    pub core_revocation_status: String,

    pub b7_status: String,

    pub rss_measurement: String,

    pub wallet_kdf: WalletKdfEnvironment,

    pub configuration: BenchmarkConfigurationEnvironment,
}

#[derive(Clone, Debug, Serialize)]
pub struct WalletKdfEnvironment {
    pub algorithm: String,

    pub salt_bytes: usize,

    pub memory_kib: u32,

    pub iterations: u32,

    pub parallelism: u32,

    pub output_bytes: u32,
}

#[derive(Clone, Debug, Serialize)]
pub struct BenchmarkConfigurationEnvironment {
    pub warmups: usize,

    pub samples: usize,

    pub repeats: usize,

    pub rss_sample_interval_us: u64,

    pub reduced_sample_reason: Option<String>,

    pub external_did_web: Option<String>,
}

pub fn capture_environment(
    workspace_root: &Path,
    config: &BenchmarkConfig,
) -> Result<BenchmarkEnvironment, BenchmarkError> {
    let wallet_kdf = wallet_kdf_parameters();

    Ok(BenchmarkEnvironment {
        manifest_version: "PPDIDZKP-BENCHMARK-ENVIRONMENT-V1".to_owned(),

        captured_at_unix_seconds: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| BenchmarkError::Fixture("system clock is before UNIX epoch"))?
            .as_secs(),

        cpu_model: cpu_model(),

        physical_cores: physical_core_count(),

        logical_cores: std::thread::available_parallelism()
            .map(|value| value.get())
            .unwrap_or(1),

        ram_kib: total_ram_kib(),

        os_kernel: command_output("uname", &["-s", "-r", "-m", "-o"])
            .unwrap_or_else(|_| std::env::consts::OS.to_owned()),

        rust_version: command_output("rustc", &["-V"])?,

        rust_version_verbose: command_output("rustc", &["-Vv"])?,

        cargo_version: command_output("cargo", &["-V"])?,

        project_git_sha: git_output(workspace_root, &["rev-parse", "HEAD"])?,

        project_git_dirty: !git_output(workspace_root, &["status", "--porcelain"])?.is_empty(),

        backend_revision: protocol::constants::CREDX_GIT_REVISION.to_owned(),

        cargo_lock_sha256: sha256_file(&workspace_root.join("Cargo.lock"))?,

        build_profile: "release".to_owned(),

        proof_serialization: "serde_bare".to_owned(),

        presentation_transport: "strict unpadded base64url over serde_bare".to_owned(),

        core_revocation_status: protocol::constants::CORE_REVOCATION_STATUS.to_owned(),

        b7_status: "NOT_RUN_OPTIONAL_CORE_REVOCATION_NOT_IMPLEMENTED".to_owned(),

        rss_measurement: if cfg!(target_os = "linux") {
            format!(
                "/proc/self/status VmRSS sampled every {} us",
                config.rss_sample_interval_us,
            )
        } else {
            "unsupported on this operating system".to_owned()
        },

        wallet_kdf: WalletKdfEnvironment {
            algorithm: wallet_kdf.algorithm.to_owned(),

            salt_bytes: wallet_kdf.salt_bytes,

            memory_kib: wallet_kdf.memory_kib,

            iterations: wallet_kdf.iterations,

            parallelism: wallet_kdf.parallelism,

            output_bytes: wallet_kdf.output_bytes,
        },

        configuration: BenchmarkConfigurationEnvironment {
            warmups: config.warmups,

            samples: config.samples,

            repeats: config.repeats,

            rss_sample_interval_us: config.rss_sample_interval_us,

            reduced_sample_reason: config.reduced_sample_reason.clone(),

            external_did_web: config.external_did_web.clone(),
        },
    })
}

fn command_output(command: &'static str, args: &[&str]) -> Result<String, BenchmarkError> {
    let output = Command::new(command).args(args).output()?;

    if !output.status.success() {
        return Err(BenchmarkError::CommandFailed(command));
    }

    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn git_output(workspace_root: &Path, args: &[&str]) -> Result<String, BenchmarkError> {
    let output = Command::new("git")
        .arg("-C")
        .arg(workspace_root)
        .args(args)
        .output()?;

    if !output.status.success() {
        return Err(BenchmarkError::CommandFailed("git"));
    }

    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn sha256_file(path: &Path) -> Result<String, BenchmarkError> {
    let bytes = fs::read(path)?;

    let digest = Sha256::digest(bytes);

    Ok(digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>())
}

fn cpu_model() -> String {
    #[cfg(target_os = "linux")]
    {
        if let Ok(contents) = fs::read_to_string("/proc/cpuinfo") {
            for line in contents.lines() {
                if let Some(model) = line.strip_prefix("model name")
                    && let Some((_, model)) = model.split_once(':')
                {
                    return model.trim().to_owned();
                }
            }
        }
    }

    "unknown".to_owned()
}

fn physical_core_count() -> Option<usize> {
    #[cfg(target_os = "linux")]
    {
        let contents = fs::read_to_string("/proc/cpuinfo").ok()?;

        let mut physical_id: Option<String> = None;

        let mut core_id: Option<String> = None;

        let mut cores = BTreeSet::new();

        for line in contents.lines().chain(std::iter::once("")) {
            if line.is_empty() {
                if let (Some(physical), Some(core)) = (physical_id.take(), core_id.take()) {
                    cores.insert((physical, core));
                }

                continue;
            }

            if let Some((_, value)) = line.split_once(':') {
                if line.starts_with("physical id") {
                    physical_id = Some(value.trim().to_owned());
                }

                if line.starts_with("core id") {
                    core_id = Some(value.trim().to_owned());
                }
            }
        }

        if !cores.is_empty() {
            return Some(cores.len());
        }

        None
    }

    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn total_ram_kib() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let contents = fs::read_to_string("/proc/meminfo").ok()?;

        for line in contents.lines() {
            let Some(value) = line.strip_prefix("MemTotal:") else {
                continue;
            };

            return value.split_whitespace().next()?.parse::<u64>().ok();
        }

        None
    }

    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}
