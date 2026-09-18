export type ApiErrorCode =
  | "NETWORK_ERROR"
  | "BAD_REQUEST"
  | "UNAUTHORIZED"
  | "FORBIDDEN"
  | "NOT_FOUND"
  | "CONFLICT"
  | "UNPROCESSABLE_ENTITY"
  | "SERVER_ERROR"
  | "INVALID_RESPONSE"
  | "UNKNOWN_ERROR";

export class ApiError extends Error {
  readonly code: ApiErrorCode;
  readonly status?: number;

  constructor(
    message: string,
    code: ApiErrorCode,
    status?: number,
  ) {
    super(message);
    this.name = "ApiError";
    this.code = code;
    this.status = status;
  }
}

/**
 * Creates a safe, user-facing error from an HTTP response.
 *
 * F19 security boundary:
 * Never expose arbitrary backend response bodies,
 * Rust panic text, stack traces, or cryptographic-library
 * errors to the browser UI.
 */
export function createApiError(
  status: number,
  statusText?: string,
): ApiError {
  switch (status) {
    case 400:
      return new ApiError(
        "The request could not be processed.",
        "BAD_REQUEST",
        status,
      );

    case 401:
      return new ApiError(
        "Authentication is required.",
        "UNAUTHORIZED",
        status,
      );

    case 403:
      return new ApiError(
        "You are not authorized to perform this action.",
        "FORBIDDEN",
        status,
      );

    case 404:
      return new ApiError(
        "The requested resource was not found.",
        "NOT_FOUND",
        status,
      );

    case 409:
      return new ApiError(
        "The request cannot be completed because its current state has changed.",
        "CONFLICT",
        status,
      );

    case 422:
      return new ApiError(
        "The submitted data could not be validated.",
        "UNPROCESSABLE_ENTITY",
        status,
      );

    case 500:
    case 502:
    case 503:
    case 504:
      return new ApiError(
        "The service is temporarily unavailable. Please try again.",
        "SERVER_ERROR",
        status,
      );

    default:
      return new ApiError(
        `The request could not be completed (${status}).`,
        "UNKNOWN_ERROR",
        status,
      );
  }
}

/**
 * Creates a safe error when the browser cannot reach
 * the requested service.
 */
export function createNetworkError(): ApiError {
  return new ApiError(
    "Unable to connect to the service. Please check that the service is running and try again.",
    "NETWORK_ERROR",
  );
}

/**
 * Creates a safe error when the service returns a response
 * that does not match the expected JSON/API structure.
 *
 * F19 security boundary:
 * Never include the actual response body in the error.
 */
export function createInvalidResponseError(
  resource = "service",
): ApiError {
  return new ApiError(
    `The ${resource} returned an invalid response.`,
    "INVALID_RESPONSE",
  );
}

/**
 * Converts an error into a safe message for the UI.
 *
 * Never expose arbitrary Error.message values because they
 * may contain backend implementation details, Rust panic
 * text, stack traces, or cryptographic-library errors.
 */
export function getUserFriendlyError(
  error: unknown,
  fallback = "Something went wrong. Please try again.",
): string {
  if (error instanceof ApiError) {
    return error.message;
  }

  return fallback;
}

/**
 * Compatibility alias for existing callers.
 */
export function getErrorMessage(
  error: unknown,
  fallback = "Something went wrong. Please try again.",
): string {
  return getUserFriendlyError(error, fallback);
}
