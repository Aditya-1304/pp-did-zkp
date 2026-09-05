use std::{error::Error, net::SocketAddr, path::PathBuf};

use clap::{Parser, Subcommand};
use verifier_core::{
    VerifierBootstrapConfig, VerifierServeConfig, bootstrap_verifier, serve_verifier,
};

#[derive(Parser)]
#[command(name = "verifier-service")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Bootstrap {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        master_secret_file: PathBuf,
        #[arg(long)]
        did: String,
        #[arg(long)]
        audience: String,
        #[arg(long)]
        education_did_file: PathBuf,
        #[arg(long)]
        education_definition_file: PathBuf,
        #[arg(long)]
        employment_did_file: PathBuf,
        #[arg(long)]
        employment_definition_file: PathBuf,
    },
    Serve {
        #[arg(long)]
        state_dir: PathBuf,
        #[arg(long)]
        master_secret_file: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8200")]
        listen: SocketAddr,
    },
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    match Cli::parse().command {
        Command::Bootstrap {
            state_dir,
            master_secret_file,
            did,
            audience,
            education_did_file,
            education_definition_file,
            employment_did_file,
            employment_definition_file,
        } => {
            let summary = bootstrap_verifier(VerifierBootstrapConfig {
                state_dir,
                master_secret_file,
                verifier_did: did,
                audience,
                education_did_file,
                education_definition_file,
                employment_did_file,
                employment_definition_file,
            })?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
        Command::Serve {
            state_dir,
            master_secret_file,
            listen,
        } => {
            serve_verifier(VerifierServeConfig {
                state_dir,
                master_secret_file,
                listen,
            })
            .await?;
        }
    }
    Ok(())
}
