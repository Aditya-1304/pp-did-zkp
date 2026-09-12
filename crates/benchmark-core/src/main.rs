use std::path::PathBuf;

use benchmark_core::{BenchmarkConfig, run};

use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "ppdidzkp-benchmark",
    about = "Milestone-8 reproducible PP-DID-ZKP benchmark runner"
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

    #[arg(long, default_value_t = 1_000)]
    rss_sample_interval_us: u64,

    /// Required when deliberately running fewer
    /// than the normal 100 measured operations.
    #[arg(long)]
    reduced_sample_reason: Option<String>,

    /// Optional real network did:web target.
    ///
    /// The deterministic loopback did:web benchmark
    /// always runs. When this argument is supplied,
    /// the runner additionally records real network
    /// cold and warm resolution measurements.
    #[arg(long)]
    external_did_web: Option<String>,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    let config = BenchmarkConfig {
        output_dir: cli.output_dir,

        warmups: cli.warmups,

        samples: cli.samples,

        repeats: cli.repeats,

        rss_sample_interval_us: cli.rss_sample_interval_us,

        reduced_sample_reason: cli.reduced_sample_reason,

        external_did_web: cli.external_did_web,
    };

    if let Err(error) = run(config).await {
        eprintln!("Milestone-8 benchmark failed: {error}");

        std::process::exit(1);
    }
}
