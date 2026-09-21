export type CreateVerificationRequestInput = {
  minimum_annual_income_inr: number;
};

export type VerificationRequestStatus =
  | "ISSUED"
  | "CONSUMED"
  | "EXPIRED";

/*
 * Browser-safe view model.
 *
 * This is deliberately different from the Rust
 * transport envelope. api/verifier.ts performs the
 * mapping explicitly.
 */
export type VerificationRequestPolicy = {
  minimum_education_level: number;
  maximum_education_level: number;

  minimum_annual_income_inr: number;

  require_current_validity: boolean;
  require_same_holder_binding: boolean;
};

export type VerificationRequestStatusResponse = {
  request_id: string;

  status: VerificationRequestStatus;

  created_at: number;
  expires_at: number;

  verifier_did: string;
  audience: string;

  policy: VerificationRequestPolicy;
};

/* ---------- Actual Rust transport types ---------- */

export type VerifierRequestEnvelopeTransport = {
  request: {
    version: string;

    request_id: string;

    verifier: {
      did: string;
      audience: string;
    };

    created_at: number;
    expires_at: number;
    verification_day: number;

    nonce: string;

    proof_profile: string;

    policy: {
      policy_id: string;
      policy_version: number;

      education: {
        credential_profile: string;
        accepted_definition_digests: string[];

        minimum_isced_level: number;
        maximum_isced_level: number;
      };

      employment: {
        credential_profile: string;
        accepted_definition_digests: string[];

        minimum_annual_income_inr: number;
      };

      require_same_holder_binding: boolean;
      require_current_validity: boolean;
    };
  };

  request_digest: string;

  signature: {
    algorithm: string;
    verification_method: string;
    value: string;
  };
};

export type VerificationRequestStateTransport = {
  envelope: VerifierRequestEnvelopeTransport;
  status: VerificationRequestStatus;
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

export type RevocationStatus =
  | "NOT_CHECKED"
  | "NON_REVOKED";

export type VerificationResult = {
  version: string;

  request: RequestVerificationResult;

  cryptographic_proof_valid: boolean;

  issuers: IssuerVerificationResult[];

  holder_binding:
    HolderBindingVerificationResult;

  predicates:
    PredicateVerificationResult;

  revocation_status:
    RevocationStatus;

  policy_satisfied: boolean;

  overall: boolean;

  reason_codes: string[];
};

export type VerificationResultResponse = {
  request_id: string;

  /*
   * Deliberately no proof_generation_ms here.
   *
   * Proof-generation timing belongs to the holder
   * wallet because that is where it is measured.
   */
  result: VerificationResult;
};
