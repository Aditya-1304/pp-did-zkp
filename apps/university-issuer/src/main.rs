use std::{error::Error, net::SocketAddr, path::PathBuf};

use clap::{Parser, Subcommand};

use issuer_service::{
    BootstrapConfig, IssuerServiceRole, ServeConfig, bootstrap_issuer, serve_issuer,
};

#[derive(Parser)]
#[command(name = "university-issuer")]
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
        valid_from: i64,

        #[arg(long)]
        valid_until: i64,
    },

    Serve {
        #[arg(long)]
        state_dir: PathBuf,

        #[arg(long)]
        master_secret_file: PathBuf,

        #[arg(long)]
        subjects_file: PathBuf,

        #[arg(long, default_value = "127.0.0.1:8101")]
        listen: SocketAddr,
    },
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let cli = Cli::parse();

    match cli.command {
        Command::Bootstrap {
            state_dir,
            master_secret_file,
            did,
            valid_from,
            valid_until,
        } => {
            let summary = bootstrap_issuer(BootstrapConfig {
                role: IssuerServiceRole::University,

                issuer_did: did,

                state_dir,

                master_secret_file,

                definition_valid_from: valid_from,

                definition_valid_until: valid_until,
            })?;

            println!("{}", serde_json::to_string_pretty(&summary,)?);
        }

        Command::Serve {
            state_dir,
            master_secret_file,
            subjects_file,
            listen,
        } => {
            serve_issuer(ServeConfig {
                expected_role: IssuerServiceRole::University,

                state_dir,

                master_secret_file,

                subjects_file,

                listen,
            })
            .await?;
        }
    }

    Ok(())
}
