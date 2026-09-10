use std::{
    collections::HashMap,
    error::Error,
    fs,
    path::PathBuf,
    sync::Mutex,
    time::{Duration, Instant},
};

use reqwest::Client;

use wallet_core::{DEFAULT_IDLE_AUTO_LOCK_SECONDS, WalletCore};

use crate::{
    error::CommandError,
    model::{PendingIssuance, PendingVerification},
    network,
};

const MAX_PENDING_FLOWS: usize = 8;

pub(crate) struct AppState {
    pub wallet_path: PathBuf,

    pub wallet: Mutex<Option<WalletCore>>,

    pub http: Client,

    pub pending_issuance: Mutex<HashMap<String, PendingIssuance>>,

    pub pending_verification: Mutex<HashMap<String, PendingVerification>>,

    last_activity: Mutex<Instant>,
}

impl AppState {
    pub(crate) fn new(wallet_path: PathBuf) -> Result<Self, Box<dyn Error>> {
        if let Some(parent) = wallet_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let wallet = if wallet_path.exists() {
            Some(WalletCore::open(&wallet_path)?)
        } else {
            None
        };

        Ok(Self {
            wallet_path,

            wallet: Mutex::new(wallet),

            http: network::build_client()?,

            pending_issuance: Mutex::new(HashMap::new()),

            pending_verification: Mutex::new(HashMap::new()),

            last_activity: Mutex::new(Instant::now()),
        })
    }

    pub(crate) fn touch(&self) -> Result<(), CommandError> {
        let mut activity = self
            .last_activity
            .lock()
            .map_err(|_| CommandError::internal())?;

        *activity = Instant::now();

        Ok(())
    }

    pub(crate) fn clear_pending(&self) -> Result<(), CommandError> {
        self.pending_issuance
            .lock()
            .map_err(|_| CommandError::internal())?
            .clear();

        self.pending_verification
            .lock()
            .map_err(|_| CommandError::internal())?
            .clear();

        Ok(())
    }

    pub(crate) fn insert_pending_issuance(
        &self,
        flow_id: String,
        pending: PendingIssuance,
    ) -> Result<(), CommandError> {
        let mut flows = self
            .pending_issuance
            .lock()
            .map_err(|_| CommandError::internal())?;

        if flows.len() >= MAX_PENDING_FLOWS {
            flows.clear();
        }

        flows.insert(flow_id, pending);

        Ok(())
    }

    pub(crate) fn take_pending_issuance(
        &self,
        flow_id: &str,
    ) -> Result<PendingIssuance, CommandError> {
        self.pending_issuance
            .lock()
            .map_err(|_| CommandError::internal())?
            .remove(flow_id)
            .ok_or_else(|| {
                CommandError::new(
                    "ISSUANCE_FLOW_NOT_FOUND",
                    "The issuance flow no longer exists.",
                )
            })
    }

    pub(crate) fn insert_pending_verification(
        &self,
        flow_id: String,
        pending: PendingVerification,
    ) -> Result<(), CommandError> {
        let mut flows = self
            .pending_verification
            .lock()
            .map_err(|_| CommandError::internal())?;

        if flows.len() >= MAX_PENDING_FLOWS {
            flows.clear();
        }

        flows.insert(flow_id, pending);

        Ok(())
    }

    pub(crate) fn take_pending_verification(
        &self,
        flow_id: &str,
    ) -> Result<PendingVerification, CommandError> {
        self.pending_verification
            .lock()
            .map_err(|_| CommandError::internal())?
            .remove(flow_id)
            .ok_or_else(|| {
                CommandError::new(
                    "VERIFICATION_FLOW_NOT_FOUND",
                    "The verification flow no longer exists.",
                )
            })
    }

    pub(crate) fn auto_lock_if_idle(&self) {
        let elapsed = match self.last_activity.lock() {
            Ok(activity) => activity.elapsed(),
            Err(_) => return,
        };

        if elapsed < Duration::from_secs(DEFAULT_IDLE_AUTO_LOCK_SECONDS) {
            return;
        }

        let locked = match self.wallet.lock() {
            Ok(mut wallet) => {
                if let Some(wallet) = wallet.as_mut() {
                    if wallet.is_unlocked() {
                        wallet.lock();
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            }

            Err(_) => false,
        };

        if locked {
            if let Ok(mut flows) = self.pending_issuance.lock() {
                flows.clear();
            }

            if let Ok(mut flows) = self.pending_verification.lock() {
                flows.clear();
            }
        }
    }
}
