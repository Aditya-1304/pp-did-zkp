mod commands;
mod error;
mod model;
mod network;
mod state;

use std::{thread, time::Duration};

use tauri::Manager;

use wallet_core::DEFAULT_IDLE_AUTO_LOCK_SECONDS;

use state::AppState;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let app_data = app.path().app_data_dir()?;

            let wallet_path = app_data.join("wallet.db");

            let state = AppState::new(wallet_path)?;

            app.manage(state);

            let app_handle = app.handle().clone();

            thread::spawn(move || {
                loop {
                    thread::sleep(Duration::from_secs(DEFAULT_IDLE_AUTO_LOCK_SECONDS.min(30)));

                    if let Some(state) = app_handle.try_state::<AppState>() {
                        state.auto_lock_if_idle();
                    }
                }
            });

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::wallet_status,
            commands::create_vault,
            commands::unlock_vault,
            commands::lock_vault,
            commands::touch_wallet_activity,
            commands::list_credential_summaries,
            commands::start_issuance,
            commands::complete_issuance,
            commands::cancel_issuance_flow,
            commands::create_demo_verification_request,
            commands::inspect_verification_request,
            commands::approve_and_create_presentation,
            commands::cancel_verification_flow,
        ])
        .run(tauri::generate_context!())
        .expect("holder wallet application failed");
}
