import type {
  CreateVerificationRequestInput,
  VerificationRequestStatusResponse,
  VerificationResultResponse,
} from "../types/verifier";
import { createApiError } from "./errors";

const VERIFIER_BASE_URL = "/api/verifier";

async function fetchJson<T>(
  url: string,
  options?: RequestInit,
): Promise<T> {
  const response = await fetch(url, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...(options?.headers ?? {}),
    },
  });

  /*
   * f19 security boundary:
   *
   * Do not expose arbitrary backend response bodies,
   * rust panic text, stack traces, or cryptographic
   * library errors to the browser UI.
   *
   * The API layer converts HTTP failures into
   * standardized user-facing errors.
   */
  if (!response.ok) {
    throw createApiError(
      response.status,
      response.statusText,
    );
  }

  return response.json() as Promise<T>;
}

export async function createVerificationRequest(
  policy: CreateVerificationRequestInput,
): Promise<VerificationRequestStatusResponse> {
  return fetchJson<VerificationRequestStatusResponse>(
    `${VERIFIER_BASE_URL}/v1/verification-requests`,
    {
      method: "POST",
      body: JSON.stringify({
        policy,
      }),
    },
  );
}

export async function getVerificationRequest(
  requestId: string,
): Promise<VerificationRequestStatusResponse> {
  return fetchJson<VerificationRequestStatusResponse>(
    `${VERIFIER_BASE_URL}/v1/verification-requests/${encodeURIComponent(
      requestId,
    )}`,
  );
}

export async function getVerificationResult(
  requestId: string,
): Promise<VerificationResultResponse> {
  return fetchJson<VerificationResultResponse>(
    `${VERIFIER_BASE_URL}/v1/verification-requests/${encodeURIComponent(
      requestId,
    )}/result`,
  );
}