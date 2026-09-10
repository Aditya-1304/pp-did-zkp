use std::time::{Instant, SystemTime, UNIX_EPOCH};

use domain_model::RequestStatus;

use tauri::State;

use uuid::Uuid;

use wallet_core::{
    CredentialIssuanceKind, CredentialSummary, DEFAULT_IDLE_AUTO_LOCK_SECONDS, WalletCore,
};

use zeroize::Zeroizing;

use crate::{
    error::CommandError,
    model::{
        ApproveVerificationInput, ApproveVerificationResponse, CompleteIssuanceInput,
        CompleteIssuanceResponse, CreateDemoRequestInput, CreateDemoRequestResponse,
        InspectVerificationInput, InspectVerificationResponse, IssuanceKindInput, PendingIssuance,
        PendingVerification, StartIssuanceInput, StartIssuanceResponse, WalletStatusResponse,
    },
    network,
    state::AppState,
};

#[tauri::command]
pub(crate) fn wallet_status(
    state: State<'_, AppState>,
) -> Result<WalletStatusResponse, CommandError> {
    status(&state)
}

#[tauri::command]
pub(crate) fn create_vault(
    state: State<'_, AppState>,
    password: String,
) -> Result<WalletStatusResponse, CommandError> {
    let password = Zeroizing::new(password);

    let mut slot = state.wallet.lock().map_err(|_| CommandError::internal())?;

    if slot.is_some() || state.wallet_path.exists() {
        return Err(CommandError::new(
            "VAULT_ALREADY_EXISTS",
            "A holder wallet already exists.",
        ));
    }

    let wallet = WalletCore::create(&state.wallet_path, password.as_str())
        .map_err(CommandError::from_wallet)?;

    *slot = Some(wallet);

    drop(slot);

    state.touch()?;

    status(&state)
}

#[tauri::command]
pub(crate) fn unlock_vault(
    state: State<'_, AppState>,
    password: String,
) -> Result<WalletStatusResponse, CommandError> {
    let password = Zeroizing::new(password);

    let mut slot = state.wallet.lock().map_err(|_| CommandError::internal())?;

    let wallet = slot
        .as_mut()
        .ok_or_else(|| CommandError::new("VAULT_MISSING", "Create the holder wallet first."))?;

    wallet
        .unlock(password.as_str())
        .map_err(CommandError::from_wallet)?;

    drop(slot);

    state.touch()?;

    status(&state)
}

#[tauri::command]
pub(crate) fn lock_vault(state: State<'_, AppState>) -> Result<(), CommandError> {
    {
        let mut slot = state.wallet.lock().map_err(|_| CommandError::internal())?;

        if let Some(wallet) = slot.as_mut() {
            wallet.lock();
        }
    }

    state.clear_pending()?;

    Ok(())
}

#[tauri::command]
pub(crate) fn touch_wallet_activity(state: State<'_, AppState>) -> Result<(), CommandError> {
    state.touch()
}

#[tauri::command]
pub(crate) fn list_credential_summaries(
    state: State<'_, AppState>,
) -> Result<Vec<CredentialSummary>, CommandError> {
    let summaries = {
        let slot = state.wallet.lock().map_err(|_| CommandError::internal())?;

        let wallet = require_wallet(&slot)?;

        wallet
            .list_credential_summaries()
            .map_err(CommandError::from_wallet)?
    };

    state.touch()?;

    Ok(summaries)
}

#[tauri::command]
pub(crate) async fn start_issuance(
    state: State<'_, AppState>,
    input: StartIssuanceInput,
) -> Result<StartIssuanceResponse, CommandError> {
    ensure_wallet_unlocked(&state)?;

    let base_url = input.issuer_base_url.trim().to_owned();

    let kind = match input.kind {
        IssuanceKindInput::Education => CredentialIssuanceKind::Education,

        IssuanceKindInput::Employment => CredentialIssuanceKind::Employment,
    };

    let material = network::issuer_material(&state.http, &base_url).await?;

    // Authenticate the issuer before transmitting the simulated
    // authentication code to the issuance-session endpoint.
    {
        let slot = state.wallet.lock().map_err(|_| CommandError::internal())?;

        let wallet = require_wallet(&slot)?;

        wallet
            .validate_issuance_material(
                kind,
                &material.did_document,
                &material.definition,
                unix_seconds()?,
            )
            .map_err(CommandError::from_wallet)?;
    }

    let session = network::create_issuance_session(
        &state.http,
        &base_url,
        &input.local_subject_ref,
        &input.demo_auth_code,
    )
    .await?;

    let prepared = {
        let slot = state.wallet.lock().map_err(|_| CommandError::internal())?;

        let wallet = require_wallet(&slot)?;

        match kind {
            CredentialIssuanceKind::Education => wallet.prepare_education_issuance(
                &material.did_document,
                &material.definition,
                unix_seconds()?,
            ),

            CredentialIssuanceKind::Employment => wallet.prepare_employment_issuance(
                &material.did_document,
                &material.definition,
                unix_seconds()?,
            ),
        }
        .map_err(CommandError::from_wallet)?
    };

    let (blind_request, pending_credential) = prepared.into_parts();

    let flow_id = Uuid::new_v4().to_string();

    let response = StartIssuanceResponse {
        flow_id: flow_id.clone(),

        issuer_did: material
            .definition
            .definition
            .issuer_did
            .as_str()
            .to_owned(),

        credential_profile: material
            .definition
            .definition
            .credential_profile
            .as_str()
            .to_owned(),

        issuer_definition_digest: material.definition.definition_digest.as_str().to_owned(),

        session_expires_at: session.expires_at,
    };

    state.insert_pending_issuance(
        flow_id,
        PendingIssuance {
            issuer_base_url: base_url,

            issuance_session_id: session.issuance_session_id,

            session_expires_at: session.expires_at,

            blind_request,

            pending: pending_credential,
        },
    )?;

    state.touch()?;

    Ok(response)
}

#[tauri::command]
pub(crate) async fn complete_issuance(
    state: State<'_, AppState>,
    input: CompleteIssuanceInput,
) -> Result<CompleteIssuanceResponse, CommandError> {
    ensure_wallet_unlocked(&state)?;

    let flow = state.take_pending_issuance(&input.flow_id)?;

    let PendingIssuance {
        issuer_base_url,
        issuance_session_id,
        session_expires_at,
        blind_request,
        pending,
    } = flow;

    if unix_seconds()? > session_expires_at {
        return Err(CommandError::new(
            "ISSUANCE_SESSION_EXPIRED",
            "The issuer session has expired. Start issuance again.",
        ));
    }

    let response = network::blind_issue(
        &state.http,
        &issuer_base_url,
        issuance_session_id,
        blind_request,
    )
    .await?;

    let (created_record_id, credential) = {
        let slot = state.wallet.lock().map_err(|_| CommandError::internal())?;

        let wallet = require_wallet(&slot)?;

        let record_id = wallet
            .finalize_credential_issuance(
                pending,
                &response.credential_profile,
                &response.issuer_definition_digest,
                &response.blind_credential_bundle,
            )
            .map_err(CommandError::from_wallet)?;

        let summaries = wallet
            .list_credential_summaries()
            .map_err(CommandError::from_wallet)?;

        let credential = summaries
            .into_iter()
            .find(|summary| summary.record_id == record_id)
            .ok_or_else(CommandError::internal)?;

        (record_id, credential)
    };

    state.touch()?;

    Ok(CompleteIssuanceResponse {
        created_record_id,
        credential,
    })
}

#[tauri::command]
pub(crate) fn cancel_issuance_flow(
    state: State<'_, AppState>,
    flow_id: String,
) -> Result<(), CommandError> {
    state
        .pending_issuance
        .lock()
        .map_err(|_| CommandError::internal())?
        .remove(&flow_id);

    Ok(())
}

#[tauri::command]
pub(crate) async fn create_demo_verification_request(
    state: State<'_, AppState>,
    input: CreateDemoRequestInput,
) -> Result<CreateDemoRequestResponse, CommandError> {
    ensure_wallet_unlocked(&state)?;

    if input.minimum_annual_income_inr < 0 {
        return Err(CommandError::new(
            "INVALID_POLICY",
            "Minimum annual income cannot be negative.",
        ));
    }

    let envelope = network::create_verification_request(
        &state.http,
        &input.verifier_base_url,
        input.minimum_annual_income_inr,
    )
    .await?;

    state.touch()?;

    Ok(CreateDemoRequestResponse {
        request_id: envelope.request.request_id.as_str().to_owned(),

        expires_at: envelope.request.expires_at,
    })
}

#[tauri::command]
pub(crate) async fn inspect_verification_request(
    state: State<'_, AppState>,
    input: InspectVerificationInput,
) -> Result<InspectVerificationResponse, CommandError> {
    ensure_wallet_unlocked(&state)?;

    let request_state =
        network::get_verification_request(&state.http, &input.verifier_base_url, &input.request_id)
            .await?;

    match request_state.status {
        RequestStatus::Issued => {}

        RequestStatus::Consumed => {
            return Err(CommandError::new(
                "REQUEST_ALREADY_CONSUMED",
                "This verification request has already been consumed.",
            ));
        }

        RequestStatus::Expired => {
            return Err(CommandError::new(
                "REQUEST_EXPIRED",
                "This verification request has expired.",
            ));
        }
    }

    let verifier_did = network::service_did_document(&state.http, &input.verifier_base_url).await?;

    let education = network::issuer_material(&state.http, &input.university_base_url).await?;

    let employment = network::issuer_material(&state.http, &input.employer_base_url).await?;

    let inspection = {
        let slot = state.wallet.lock().map_err(|_| CommandError::internal())?;

        let wallet = require_wallet(&slot)?;

        wallet
            .inspect_verification_request(
                &request_state.envelope,
                &verifier_did,
                &education.did_document,
                &education.definition,
                &employment.did_document,
                &employment.definition,
                unix_seconds()?,
            )
            .map_err(CommandError::from_wallet)?
    };

    let flow_id = Uuid::new_v4().to_string();

    state.insert_pending_verification(
        flow_id.clone(),
        PendingVerification {
            verifier_base_url: input.verifier_base_url,

            request: request_state.envelope,

            verifier_did,

            education_did: education.did_document,

            education_definition: education.definition,

            employment_did: employment.did_document,

            employment_definition: employment.definition,
        },
    )?;

    state.touch()?;

    Ok(InspectVerificationResponse {
        flow_id,
        inspection,
    })
}

#[tauri::command]
pub(crate) async fn approve_and_create_presentation(
    state: State<'_, AppState>,
    input: ApproveVerificationInput,
) -> Result<ApproveVerificationResponse, CommandError> {
    ensure_wallet_unlocked(&state)?;

    // Removal makes this consent handle one-shot.
    let flow = state.take_pending_verification(&input.flow_id)?;

    let request_id = flow.request.request.request_id.as_str().to_owned();

    let started = Instant::now();

    let presentation = {
        let slot = state.wallet.lock().map_err(|_| CommandError::internal())?;

        let wallet = require_wallet(&slot)?;

        wallet
            .create_compound_presentation_after_consent(
                &flow.request,
                &flow.verifier_did,
                &flow.education_did,
                &flow.education_definition,
                &flow.employment_did,
                &flow.employment_definition,
                unix_seconds()?,
            )
            .map_err(CommandError::from_wallet)?
    };

    let proof_generation_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    // Critical privacy boundary:
    // PresentationEnvelopeV1 goes directly from Rust to the verifier.
    // It is never returned to JavaScript.
    let result =
        network::submit_presentation(&state.http, &flow.verifier_base_url, &presentation).await?;

    state.touch()?;

    Ok(ApproveVerificationResponse {
        request_id,
        proof_generation_ms,
        result,
    })
}

#[tauri::command]
pub(crate) fn cancel_verification_flow(
    state: State<'_, AppState>,
    flow_id: String,
) -> Result<(), CommandError> {
    state
        .pending_verification
        .lock()
        .map_err(|_| CommandError::internal())?
        .remove(&flow_id);

    Ok(())
}

fn status(state: &AppState) -> Result<WalletStatusResponse, CommandError> {
    let slot = state.wallet.lock().map_err(|_| CommandError::internal())?;

    Ok(WalletStatusResponse {
        exists: slot.is_some(),

        unlocked: slot.as_ref().is_some_and(WalletCore::is_unlocked),

        idle_auto_lock_seconds: DEFAULT_IDLE_AUTO_LOCK_SECONDS,
    })
}

fn ensure_wallet_unlocked(state: &AppState) -> Result<(), CommandError> {
    let slot = state.wallet.lock().map_err(|_| CommandError::internal())?;

    let wallet = require_wallet(&slot)?;

    if !wallet.is_unlocked() {
        return Err(CommandError::new(
            "WALLET_LOCKED",
            "Unlock the wallet before continuing.",
        ));
    }

    Ok(())
}

fn require_wallet(slot: &Option<WalletCore>) -> Result<&WalletCore, CommandError> {
    slot.as_ref()
        .ok_or_else(|| CommandError::new("VAULT_MISSING", "Create the holder wallet first."))
}

fn unix_seconds() -> Result<i64, CommandError> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| CommandError::internal())?;

    i64::try_from(duration.as_secs()).map_err(|_| CommandError::internal())
}
