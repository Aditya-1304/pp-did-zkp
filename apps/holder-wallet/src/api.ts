import { invoke } from "@tauri-apps/api/core";

import type {
  ApproveVerificationResponse,
  CompleteIssuanceResponse,
  CreateDemoRequestInput,
  CreateDemoRequestResponse,
  CredentialSummary,
  InspectVerificationInput,
  InspectVerificationResponse,
  StartIssuanceInput,
  StartIssuanceResponse,
  WalletStatus,
} from "./types";

export function walletStatus(): Promise<WalletStatus> {
  return invoke<WalletStatus>("wallet_status");
}

export function createVault(
  password: string,
): Promise<WalletStatus> {
  return invoke<WalletStatus>("create_vault", {
    password,
  });
}

export function unlockVault(
  password: string,
): Promise<WalletStatus> {
  return invoke<WalletStatus>("unlock_vault", {
    password,
  });
}

export function lockVault(): Promise<void> {
  return invoke<void>("lock_vault");
}

export function touchWalletActivity(): Promise<void> {
  return invoke<void>("touch_wallet_activity");
}

export function listCredentialSummaries(): Promise<
  CredentialSummary[]
> {
  return invoke<CredentialSummary[]>(
    "list_credential_summaries",
  );
}

export function startIssuance(
  input: StartIssuanceInput,
): Promise<StartIssuanceResponse> {
  return invoke<StartIssuanceResponse>(
    "start_issuance",
    { input },
  );
}

export function completeIssuance(
  flowId: string,
): Promise<CompleteIssuanceResponse> {
  return invoke<CompleteIssuanceResponse>(
    "complete_issuance",
    {
      input: {
        flow_id: flowId,
      },
    },
  );
}

export function cancelIssuanceFlow(
  flowId: string,
): Promise<void> {
  return invoke<void>("cancel_issuance_flow", {
    flowId,
  });
}

export function createDemoVerificationRequest(
  input: CreateDemoRequestInput,
): Promise<CreateDemoRequestResponse> {
  return invoke<CreateDemoRequestResponse>(
    "create_demo_verification_request",
    { input },
  );
}

export function inspectVerificationRequest(
  input: InspectVerificationInput,
): Promise<InspectVerificationResponse> {
  return invoke<InspectVerificationResponse>(
    "inspect_verification_request",
    { input },
  );
}

export function approveAndCreatePresentation(
  flowId: string,
): Promise<ApproveVerificationResponse> {
  return invoke<ApproveVerificationResponse>(
    "approve_and_create_presentation",
    {
      input: {
        flow_id: flowId,
      },
    },
  );
}

export function cancelVerificationFlow(
  flowId: string,
): Promise<void> {
  return invoke<void>("cancel_verification_flow", {
    flowId,
  });
}
