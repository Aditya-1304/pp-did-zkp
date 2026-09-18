export type WalletStatus = {
  exists: boolean;
  unlocked: boolean;
  idle_auto_lock_seconds: number;
};

export type CredentialSummary = {
  record_id: string;
  issuer_did: string;
  credential_profile: string;
  credential_profile_version: number;
  issuer_definition_digest: string;
};

export type IssuanceKind =
  | "education"
  | "employment";

export type StartIssuanceInput = {
  kind: IssuanceKind;
  issuer_base_url: string;
  local_subject_ref: string;
  demo_auth_code: string;
};

export type StartIssuanceResponse = {
  flow_id: string;
  issuer_did: string;
  credential_profile: string;
  issuer_definition_digest: string;
  session_expires_at: number;
};

export type CompleteIssuanceResponse = {
  created_record_id: string;
  credential: CredentialSummary;
};

/*
 * Development-only request creation.
 *
 * This type is kept because the existing Tauri command
 * still exists in the backend. It is not required for
 * the normal F8 holder verification flow.
 */
export type CreateDemoRequestInput = {
  verifier_base_url: string;
  minimum_annual_income_inr: number;
};

export type CreateDemoRequestResponse = {
  request_id: string;
  expires_at: number;
};

export type InspectVerificationInput = {
  verifier_base_url: string;
  request_id: string;
  university_base_url: string;
  employer_base_url: string;
};

export type VerificationRequestInspection = {
  request_id: string;
  verifier_did: string;
  audience: string;

  education_issuer_did: string;
  employment_issuer_did: string;

  policy_id: string;
  policy_version: number;

  created_at: number;
  expires_at: number;
  verification_day: number;

  minimum_isced_level: number;
  maximum_isced_level: number;
  minimum_annual_income_inr: number;

  require_same_holder_binding: boolean;
  require_current_validity: boolean;

  will_reveal: string[];
  will_prove_privately: string[];
  kept_hidden: string[];
};

export type InspectVerificationResponse = {
  flow_id: string;
  inspection: VerificationRequestInspection;
};

/* ---------- Verification Result V1 ---------- */

export type RequestVerificationResult = {
  authenticated: boolean;
  fresh: boolean;
  not_expired: boolean;
  not_previously_consumed: boolean;
};

export type IssuerVerificationResult = {
  role: string;
  did_resolved: boolean;
  credential_definition_authenticated: boolean;
  trusted_for_profile: boolean;
};

export type HolderBindingVerificationResult = {
  same_hidden_binding: boolean;
};

export type PredicateVerificationResult = {
  minimum_education_level: boolean;
  minimum_income: boolean;
  education_currently_valid: boolean;
  employment_currently_valid: boolean;
};

/*
 * Keep this aligned with the Rust RevocationStatus enum.
 *
 * Current B5 flow:
 *   NOT_CHECKED
 *
 * Future B7 flow:
 *   NON_REVOKED
 */
export type RevocationStatus =
  | "NOT_CHECKED"
  | "NON_REVOKED";

export type VerificationResult = {
  version: string;

  request: RequestVerificationResult;

  cryptographic_proof_valid: boolean;

  issuers: IssuerVerificationResult[];

  holder_binding: HolderBindingVerificationResult;

  predicates: PredicateVerificationResult;

  revocation_status: RevocationStatus;

  policy_satisfied: boolean;

  overall: boolean;

  reason_codes: string[];
};

export type ApproveVerificationResponse = {
  request_id: string;

  proof_generation_ms: number;

  result: VerificationResult;
};

export type CommandError = {
  code: string;
  message: string;
};