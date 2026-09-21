import type {
  CreateVerificationRequestInput,
  VerificationRequestStateTransport,
  VerificationRequestStatus,
  VerificationRequestStatusResponse,
  VerificationResult,
  VerificationResultResponse,
  VerifierRequestEnvelopeTransport,
} from "../types/verifier";

import {
  createApiError,
  createInvalidResponseError,
  createNetworkError,
} from "./errors";

const VERIFIER_BASE_URL =
  "/api/verifier";

async function fetchJson<T>(
  url: string,
  options?: RequestInit,
): Promise<T> {
  const headers =
    new Headers(
      options?.headers,
    );

  if (
    !headers.has(
      "Accept",
    )
  ) {
    headers.set(
      "Accept",
      "application/json",
    );
  }

  if (
    options?.body !== undefined &&
    !headers.has(
      "Content-Type",
    )
  ) {
    headers.set(
      "Content-Type",
      "application/json",
    );
  }

  let response: Response;

  try {
    response =
      await fetch(
        url,
        {
          ...options,
          headers,
        },
      );
  } catch {
    throw createNetworkError();
  }

  if (!response.ok) {
    throw createApiError(
      response.status,
      response.statusText,
    );
  }

  try {
    return await response.json()
      as T;
  } catch {
    throw createInvalidResponseError(
      "verifier service",
    );
  }
}

/*
 * Converts the canonical Rust request envelope
 * into the browser view model.
 *
 * This explicit mapping is important. Do not make
 * the frontend pretend the Rust transport envelope
 * is already flattened.
 */
export function mapRequestEnvelopeToView(
  envelope:
    VerifierRequestEnvelopeTransport,

  status:
    VerificationRequestStatus =
      "ISSUED",
): VerificationRequestStatusResponse {
  const request =
    envelope.request;

  return {
    request_id:
      request.request_id,

    status,

    created_at:
      request.created_at,

    expires_at:
      request.expires_at,

    verifier_did:
      request.verifier.did,

    audience:
      request.verifier.audience,

    policy: {
      minimum_education_level:
        request.policy
          .education
          .minimum_isced_level,

      maximum_education_level:
        request.policy
          .education
          .maximum_isced_level,

      minimum_annual_income_inr:
        request.policy
          .employment
          .minimum_annual_income_inr,

      require_current_validity:
        request.policy
          .require_current_validity,

      require_same_holder_binding:
        request.policy
          .require_same_holder_binding,
    },
  };
}

export function mapRequestStateToView(
  state:
    VerificationRequestStateTransport,
): VerificationRequestStatusResponse {
  return mapRequestEnvelopeToView(
    state.envelope,
    state.status,
  );
}

export async function createVerificationRequest(
  input:
    CreateVerificationRequestInput,
): Promise<
  VerificationRequestStatusResponse
> {
  const envelope =
    await fetchJson<
      VerifierRequestEnvelopeTransport
    >(
      `${VERIFIER_BASE_URL}/v1/verification-requests`,
      {
        method: "POST",

        body:
          JSON.stringify({
            minimum_annual_income_inr:
              input
                .minimum_annual_income_inr,
          }),
      },
    );

  return mapRequestEnvelopeToView(
    envelope,
    "ISSUED",
  );
}

export async function getVerificationRequest(
  requestId: string,
): Promise<
  VerificationRequestStatusResponse
> {
  const state =
    await fetchJson<
      VerificationRequestStateTransport
    >(
      `${VERIFIER_BASE_URL}/v1/verification-requests/${encodeURIComponent(
        requestId,
      )}`,
    );

  return mapRequestStateToView(
    state,
  );
}

export async function getVerificationResult(
  requestId: string,
): Promise<
  VerificationResultResponse
> {
  const result =
    await fetchJson<
      VerificationResult
    >(
      `${VERIFIER_BASE_URL}/demo/v1/verification-results/${encodeURIComponent(
        requestId,
      )}`,
    );

  return {
    request_id:
      requestId,

    result,
  };
}
