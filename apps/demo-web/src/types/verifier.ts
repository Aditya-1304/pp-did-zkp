export type CreateVerificationRequestInput = {
  minimum_education_level: number;
  maximum_education_level: number;
  minimum_annual_income: number;
  require_current_validity: boolean;
  require_same_holder_binding: boolean;
};

export type VerificationRequestStatus =
  | "ISSUED"
  | "CONSUMED"
  | "EXPIRED";

export type VerificationRequestPolicy = {
  minimum_education_level: number;
  maximum_education_level: number;
  minimum_annual_income: number;
  require_current_validity: boolean;
  require_same_holder_binding: boolean;
};

export type VerificationRequestStatusResponse = {
  request_id: string;
  status: VerificationRequestStatus;
  created_at?: string;
  expires_at?: string;
  verifier_did?: string;
  audience?: string;
  policy?: VerificationRequestPolicy;
};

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


export type VerificationResultResponse = {
  request_id: string;
  proof_generation_ms: number;
  result: VerificationResult;
};