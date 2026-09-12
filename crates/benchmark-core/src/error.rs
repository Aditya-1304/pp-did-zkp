use std::{io, path::PathBuf};

use crypto_adapter::CryptoAdapterError;
use did_resolver::DidResolverError;
use protocol::ProtocolError;
use thiserror::Error;
use wallet_core::WalletError;

#[derive(Debug, Error)]
pub enum BenchmarkError {
    #[error("Milestone-8 final benchmarks must run using a release build")]
    ReleaseBuildRequired,

    #[error("benchmark configuration is invalid: {0}")]
    InvalidConfiguration(String),

    #[error(
        "benchmark output directory already exists: {}",
        .0.display()
    )]
    OutputDirectoryExists(PathBuf),

    #[error("benchmark fixture construction failed: {0}")]
    Fixture(&'static str),

    #[error("system command failed: {0}")]
    CommandFailed(&'static str),

    #[error(transparent)]
    Crypto(#[from] CryptoAdapterError),

    #[error(transparent)]
    Did(#[from] DidResolverError),

    #[error(transparent)]
    Wallet(#[from] WalletError),

    #[error(transparent)]
    Protocol(#[from] ProtocolError),

    #[error(transparent)]
    Json(#[from] serde_json::Error),

    #[error(transparent)]
    Io(#[from] io::Error),
}
