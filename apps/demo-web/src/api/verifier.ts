import {
  createApiError,
  createInvalidResponseError,
  createNetworkError,
} from "./errors";

import type {
  CreateVerificationRequestInput,
  VerificationRequestStatusResponse,
  VerificationResultResponse,
} from "../types/verifier";

const VERIFIER_BASE_URL =
  "/api/verifier";

async function fetchJson<T>(
  url: string,
  options?: RequestInit,
): Promise<T> {
  let response: Response;

  try {
    response = await fetch(url, {
      ...options,
      headers: {
        "Content-Type": "application/json",
        ...(options?.headers ?? {}),
      },
    });
  } catch {
    throw createNetworkError();
  }

  if (!response.ok) {
    let message: string | null = null;

    try {
      const body: unknown =
        await response.json();

      if (
        typeof body === "object" &&
        body !== null
      ) {
        const data =
          body as Record<
            string,
            unknown
          >;

        if (
          typeof data.detail ===
          "string"
        ) {
          message = data.detail;
        } else if (
          typeof data.message ===
          "string"
        ) {
          message = data.message;
        }
      }
    } catch {
      // Keep the standardized status error.
    }

    const apiError = createApiError(
      response.status,
      response.statusText,
    );

    if (message) {
      throw new Error(message);
    }

    throw apiError;
  }

  try {
    return (await response.json()) as T;
  } catch {
    throw createInvalidResponseError();
  }
}

/**
 * F12
 *
 * Creates a new verification request.
 */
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

/**
 * F12
 *
 * Retrieves the current state of a verification
 * request.
 */
export async function getVerificationRequest(
  requestId: string,
): Promise<VerificationRequestStatusResponse> {
  return fetchJson<VerificationRequestStatusResponse>(
    `${VERIFIER_BASE_URL}/v1/verification-requests/${encodeURIComponent(
      requestId,
    )}`,
  );
}

/**
 * F13
 *
 * Retrieves the final verification result.
 *
 * IMPORTANT:
 * The exact backend result endpoint must match
 * the endpoint implemented by the backend team.
 *
 * This frontend integration boundary is kept
 * intentionally for the final backend integration.
 */
export async function getVerificationResult(
  requestId: string,
): Promise<VerificationResultResponse> {
  return fetchJson<VerificationResultResponse>(
    `${VERIFIER_BASE_URL}/v1/verification-requests/${encodeURIComponent(
      requestId,
    )}/result`,
  );
}