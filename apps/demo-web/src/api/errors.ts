export type ApiErrorCode =
  | "NETWORK"
  | "TIMEOUT"
  | "NOT_FOUND"
  | "BAD_REQUEST"
  | "SERVER"
  | "INVALID_RESPONSE"
  | "UNKNOWN";

export class ApiError extends Error {
  readonly code: ApiErrorCode;
  readonly status: number | null;

  constructor(
    message: string,
    code: ApiErrorCode = "UNKNOWN",
    status: number | null = null,
  ) {
    super(message);

    this.name = "ApiError";
    this.code = code;
    this.status = status;
  }
}

export function getUserFriendlyError(
  error: unknown,
  fallback = "Something went wrong. Please try again.",
): string {
  if (error instanceof ApiError) {
    return error.message;
  }

  if (error instanceof Error) {
    if (
      error.name === "AbortError" ||
      error.message.toLowerCase().includes("timeout")
    ) {
      return "The request took too long to complete. Please try again.";
    }

    if (
      error.message
        .toLowerCase()
        .includes("failed to fetch")
    ) {
      return "The service could not be reached. Please check that the service is available and try again.";
    }

    return error.message || fallback;
  }

  return fallback;
}

export function createApiError(
  status: number,
  statusText?: string,
): ApiError {
  if (status === 400) {
    return new ApiError(
      "The request could not be processed. Please check the supplied information.",
      "BAD_REQUEST",
      status,
    );
  }

  if (status === 404) {
    return new ApiError(
      "The requested resource was not found.",
      "NOT_FOUND",
      status,
    );
  }

  if (status >= 500) {
    return new ApiError(
      "The service encountered an internal error. Please try again later.",
      "SERVER",
      status,
    );
  }

  return new ApiError(
    statusText
      ? `The service returned an unexpected response (${status}: ${statusText}).`
      : `The service returned an unexpected response (${status}).`,
    "UNKNOWN",
    status,
  );
}

export function createNetworkError(): ApiError {
  return new ApiError(
    "The service could not be reached. Please check that the service is available and try again.",
    "NETWORK",
  );
}

export function createInvalidResponseError(): ApiError {
  return new ApiError(
    "The service returned an unexpected response. Please try again.",
    "INVALID_RESPONSE",
  );
}