import type {
  CreateVerificationRequestInput,
  VerificationRequestStatusResponse,
} from "../types/verifier";

/**
 * F12 verifier API integration boundary.
 *
 * The verifier backend is intentionally NOT connected yet.
 *
 * Real endpoints that will be connected later:
 *
 * POST /v1/verification-requests
 * GET  /v1/verification-requests/{request_id}
 */

const BACKEND_NOT_CONNECTED_MESSAGE =
  "Verifier backend is not connected yet. The F12 frontend is ready for the real verifier API integration.";

export async function createVerificationRequest(
  _policy: CreateVerificationRequestInput,
): Promise<VerificationRequestStatusResponse> {
  throw new Error(BACKEND_NOT_CONNECTED_MESSAGE);
}

export async function getVerificationRequest(
  _requestId: string,
): Promise<VerificationRequestStatusResponse> {
  throw new Error(BACKEND_NOT_CONNECTED_MESSAGE);
}