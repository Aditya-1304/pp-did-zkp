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