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
  const response = await fetch(url, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...(options?.headers ?? {}),
    },
  });

  if (!response.ok) {
    let message =
      `Verifier API returned ${response.status}.`;

    try {
      const body =
        await response.json();

      if (
        body &&
        typeof body.detail ===
          "string"
      ) {
        message = body.detail;
      } else if (
        body &&
        typeof body.message ===
          "string"
      ) {
        message = body.message;
      }
    } catch {
      // Keep the default HTTP error message.
    }

    throw new Error(message);
  }

  return response.json() as Promise<T>;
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
 * This is the frontend integration boundary.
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