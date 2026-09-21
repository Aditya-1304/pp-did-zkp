import {
  useCallback,
  useEffect,
  useRef,
  useState,
} from "react";

import {
  Check,
  CheckCircle2,
  Clipboard,
  Clock3,
  Copy,
  FileCheck2,
  Loader2,
  RefreshCw,
  ShieldCheck,
  XCircle,
} from "lucide-react";

import PageShell from "../components/PageShell";
import StatusBadge from "../components/StatusBadge";
import VerificationResult from "../components/VerificationResult";
import ErrorState from "../components/ErrorState";

import {
  createVerificationRequest,
  getVerificationRequest,
  getVerificationResult,
} from "../api/verifier";

import {
  getUserFriendlyError,
} from "../api/errors";

import type {
  VerificationRequestStatusResponse,
  VerificationResultResponse,
} from "../types/verifier";

const DEFAULT_MINIMUM_INCOME =
  800_000;

const POLL_INTERVAL_MS =
  3_000;

function formatDate(
  value:
    number | undefined,
): string {
  if (
    value === undefined
  ) {
    return "Not available";
  }

  const date =
    new Date(
      value * 1000,
    );

  if (
    Number.isNaN(
      date.getTime(),
    )
  ) {
    return "Not available";
  }

  return date
    .toLocaleString();
}

function formatIncome(
  value:
    number | undefined,
): string {
  if (
    value === undefined
  ) {
    return "Not available";
  }

  return `₹${value.toLocaleString(
    "en-IN",
  )}`;
}

function getStatusLabel(
  status:
    VerificationRequestStatusResponse[
      "status"
    ],
): string {
  switch (status) {
    case "CONSUMED":
      return "PRESENTATION RECEIVED";

    case "EXPIRED":
      return "EXPIRED";

    case "ISSUED":
    default:
      return "WAITING FOR HOLDER";
  }
}

function getStatusTone(
  status:
    VerificationRequestStatusResponse[
      "status"
    ],
):
  | "success"
  | "danger"
  | "neutral" {
  switch (status) {
    case "CONSUMED":
      return "success";

    case "EXPIRED":
      return "danger";

    case "ISSUED":
    default:
      return "neutral";
  }
}

function PolicyRow({
  label,
  value,
}: {
  label: string;
  value: string;
}) {
  return (
    <div className="verifier-policy-row">
      <span>
        {label}
      </span>

      <strong>
        {value}
      </strong>
    </div>
  );
}

function RequestDetails({
  request,
}: {
  request:
    VerificationRequestStatusResponse;
}) {
  return (
    <div className="verifier-request-details">
      <div className="verifier-request-id-card">
        <span className="verifier-label">
          Verification Request ID
        </span>

        <code>
          {request.request_id}
        </code>
      </div>

      <div className="verifier-detail-grid">
        <div className="verifier-detail-card">
          <span>
            Created
          </span>

          <strong>
            {formatDate(
              request.created_at,
            )}
          </strong>
        </div>

        <div className="verifier-detail-card">
          <span>
            Expires
          </span>

          <strong>
            {formatDate(
              request.expires_at,
            )}
          </strong>
        </div>

        <div className="verifier-detail-card">
          <span>
            Verifier DID
          </span>

          <code>
            {request.verifier_did}
          </code>
        </div>

        <div className="verifier-detail-card">
          <span>
            Audience
          </span>

          <code>
            {request.audience}
          </code>
        </div>
      </div>

      <div className="verifier-policy-card">
        <div className="verifier-policy-heading">
          <ShieldCheck size={18} />

          <div>
            <strong>
              Signed Verification Policy
            </strong>

            <span>
              These values come from the
              actual verifier request returned
              by the backend.
            </span>
          </div>
        </div>

        <div className="verifier-policy-list">
          <PolicyRow
            label="Education"
            value={`ISCED ${request.policy.minimum_education_level}-${request.policy.maximum_education_level}`}
          />

          <PolicyRow
            label="Minimum annual income"
            value={
              formatIncome(
                request.policy
                  .minimum_annual_income_inr,
              )
            }
          />

          <PolicyRow
            label="Current validity"
            value={
              request.policy
                .require_current_validity
                ? "Required"
                : "Not required"
            }
          />

          <PolicyRow
            label="Same-holder binding"
            value={
              request.policy
                .require_same_holder_binding
                ? "Required"
                : "Not required"
            }
          />
        </div>
      </div>
    </div>
  );
}

export default function Verifier() {
  const [
    minimumIncome,
    setMinimumIncome,
  ] = useState(
    DEFAULT_MINIMUM_INCOME,
  );

  const [
    request,
    setRequest,
  ] =
    useState<
      VerificationRequestStatusResponse
      | null
    >(null);

  const [
    verificationResult,
    setVerificationResult,
  ] =
    useState<
      VerificationResultResponse
      | null
    >(null);

  const [
    creating,
    setCreating,
  ] =
    useState(false);

  const [
    polling,
    setPolling,
  ] =
    useState(false);

  const [
    resultLoading,
    setResultLoading,
  ] =
    useState(false);

  const [
    requestError,
    setRequestError,
  ] =
    useState<
      string | null
    >(null);

  const [
    resultError,
    setResultError,
  ] =
    useState<
      string | null
    >(null);

  const [
    copied,
    setCopied,
  ] =
    useState(false);

  const pollTimer =
    useRef<
      number | null
    >(null);

  const stopPolling =
    useCallback(
      () => {
        if (
          pollTimer.current
          !== null
        ) {
          window.clearInterval(
            pollTimer.current,
          );

          pollTimer.current =
            null;
        }

        setPolling(false);
      },
      [],
    );

  const loadVerificationResult =
    useCallback(
      async (
        requestId: string,
      ) => {
        setResultLoading(
          true,
        );

        setResultError(
          null,
        );

        try {
          const result =
            await getVerificationResult(
              requestId,
            );

          setVerificationResult(
            result,
          );

          return result;
        } catch (error) {
          setResultError(
            getUserFriendlyError(
              error,
              "Unable to retrieve the verification result.",
            ),
          );

          return null;
        } finally {
          setResultLoading(
            false,
          );
        }
      },
      [],
    );

  const refreshRequest =
    useCallback(
      async (
        requestId: string,
      ) => {
        setRequestError(
          null,
        );

        try {
          const updated =
            await getVerificationRequest(
              requestId,
            );

          setRequest(
            updated,
          );

          if (
            updated.status
            === "CONSUMED"
          ) {
            stopPolling();

            void loadVerificationResult(
              updated.request_id,
            );
          }

          if (
            updated.status
            === "EXPIRED"
          ) {
            stopPolling();
          }

          return updated;
        } catch (error) {
          setRequestError(
            getUserFriendlyError(
              error,
              "Unable to refresh the verification request.",
            ),
          );

          return null;
        }
      },
      [
        loadVerificationResult,
        stopPolling,
      ],
    );

  const startPolling =
    useCallback(
      (
        requestId: string,
      ) => {
        stopPolling();

        setPolling(
          true,
        );

        pollTimer.current =
          window.setInterval(
            () => {
              void refreshRequest(
                requestId,
              );
            },
            POLL_INTERVAL_MS,
          );
      },
      [
        refreshRequest,
        stopPolling,
      ],
    );

  useEffect(
    () => {
      return () => {
        if (
          pollTimer.current
          !== null
        ) {
          window.clearInterval(
            pollTimer.current,
          );
        }
      };
    },
    [],
  );

  const handleCreateRequest =
    async () => {
      if (
        !Number.isSafeInteger(
          minimumIncome,
        )
        || minimumIncome < 0
      ) {
        setRequestError(
          "Minimum annual income must be a non-negative whole number.",
        );

        return;
      }

      setCreating(true);

      setRequestError(
        null,
      );

      setResultError(
        null,
      );

      setVerificationResult(
        null,
      );

      setCopied(false);

      stopPolling();

      try {
        const created =
          await createVerificationRequest(
            {
              minimum_annual_income_inr:
                minimumIncome,
            },
          );

        setRequest(
          created,
        );

        if (
          created.status
          === "ISSUED"
        ) {
          startPolling(
            created.request_id,
          );
        }
      } catch (error) {
        setRequestError(
          getUserFriendlyError(
            error,
            "Unable to create the verification request.",
          ),
        );
      } finally {
        setCreating(
          false,
        );
      }
    };

  const handleRefreshRequest =
    async () => {
      if (!request) {
        return;
      }

      await refreshRequest(
        request.request_id,
      );
    };

  const handleRefreshResult =
    async () => {
      if (!request) {
        return;
      }

      await loadVerificationResult(
        request.request_id,
      );
    };

  const handleCopy =
    async () => {
      if (!request) {
        return;
      }

      try {
        await navigator
          .clipboard
          .writeText(
            request.request_id,
          );

        setCopied(true);

        window.setTimeout(
          () => {
            setCopied(
              false,
            );
          },
          2_000,
        );
      } catch {
        setRequestError(
          "Unable to copy the request ID.",
        );
      }
    };

  const handleCreateAnother =
    () => {
      stopPolling();

      setRequest(null);

      setVerificationResult(
        null,
      );

      setRequestError(
        null,
      );

      setResultError(
        null,
      );

      setCopied(false);

      setResultLoading(
        false,
      );
    };

  return (
    <PageShell
      eyebrow="Verifier"
      title="Private Verification Portal"
      description="Create a signed verification request and wait for the holder wallet to submit a privacy-preserving proof."
    >
      <section className="verifier-intro">
        <div className="verifier-intro-icon">
          <FileCheck2 size={28} />
        </div>

        <div>
          <h2>
            Verifier controls the request
          </h2>

          <p>
            The verifier creates the signed
            policy request. The holder wallet
            authenticates that request before
            asking the holder for consent.
          </p>
        </div>
      </section>

      {!request && (
        <section className="verifier-create-section">
          <div className="verifier-section-heading">
            <div>
              <span className="section-kicker">
                Step 1
              </span>

              <h3>
                Create verification request
              </h3>

              <p>
                The frozen B5 policy requires
                ISCED 6-8, current credential
                validity and same-holder
                binding. Only the income
                threshold is configurable.
              </p>
            </div>
          </div>

          <div className="verifier-form-card">
            <div className="verifier-form-grid">
              <label className="verifier-field">
                <span>
                  Minimum annual income
                </span>

                <div className="verifier-input-prefix">
                  <span>
                    ₹
                  </span>

                  <input
                    type="number"
                    min="0"
                    step="10000"
                    value={
                      minimumIncome
                    }
                    onChange={
                      (
                        event,
                      ) => {
                        const parsed =
                          Number(
                            event
                              .target
                              .value,
                          );

                        setMinimumIncome(
                          Number
                            .isFinite(
                              parsed,
                            )
                            ? Math.max(
                                0,
                                Math.trunc(
                                  parsed,
                                ),
                              )
                            : 0,
                        );
                      }
                    }
                  />
                </div>
              </label>
            </div>

            <div className="verifier-policy-card">
              <div className="verifier-policy-heading">
                <ShieldCheck
                  size={18}
                />

                <div>
                  <strong>
                    Frozen B5 requirements
                  </strong>

                  <span>
                    These requirements are
                    enforced by the verifier
                    backend.
                  </span>
                </div>
              </div>

              <div className="verifier-policy-list">
                <PolicyRow
                  label="Education"
                  value="ISCED 6-8"
                />

                <PolicyRow
                  label="Minimum annual income"
                  value={
                    formatIncome(
                      minimumIncome,
                    )
                  }
                />

                <PolicyRow
                  label="Current validity"
                  value="Required"
                />

                <PolicyRow
                  label="Same-holder binding"
                  value="Required"
                />
              </div>
            </div>

            <button
              type="button"
              className="primary-button verifier-create-button"
              disabled={
                creating
              }
              onClick={
                () => {
                  void handleCreateRequest();
                }
              }
            >
              {creating ? (
                <>
                  <Loader2
                    size={17}
                    className="spin-icon"
                  />

                  Creating Request...
                </>
              ) : (
                <>
                  <FileCheck2
                    size={17}
                  />

                  Create Verification Request
                </>
              )}
            </button>
          </div>
        </section>
      )}

      {requestError && (
        <section className="section-block compact">
          <ErrorState
            title="Verifier request error"
            message={
              requestError
            }
            onRetry={
              request
                ? () => {
                    void handleRefreshRequest();
                  }
                : () => {
                    void handleCreateRequest();
                  }
            }
            retryLabel={
              request
                ? "Refresh Request"
                : "Try Again"
            }
          />
        </section>
      )}

      {request && (
        <section className="verifier-request-section">
          <div className="verifier-request-header">
            <div>
              <span className="section-kicker">
                Step 2
              </span>

              <div className="verifier-request-title">
                <h3>
                  Verification request
                </h3>

                <StatusBadge
                  label={
                    getStatusLabel(
                      request.status,
                    )
                  }
                  tone={
                    getStatusTone(
                      request.status,
                    )
                  }
                />
              </div>

              <p>
                {request.status
                === "ISSUED"
                  ? "Share the request ID with the holder wallet. This page will poll the real verifier request state."
                  : request.status
                      === "CONSUMED"
                    ? "The holder presentation was accepted and this request has been atomically consumed."
                    : "The request has expired and can no longer be used."}
              </p>
            </div>

            <div className="verifier-request-actions">
              <button
                type="button"
                className="secondary-button"
                onClick={
                  () => {
                    void handleRefreshRequest();
                  }
                }
              >
                <RefreshCw
                  size={16}
                  className={
                    polling
                      ? "spin-icon"
                      : undefined
                  }
                />

                Refresh
              </button>

              <button
                type="button"
                className="secondary-button"
                onClick={
                  handleCreateAnother
                }
              >
                <Copy size={16} />

                Create Another
              </button>
            </div>
          </div>

          <div className="verifier-live-status">
            {request.status
              === "ISSUED" && (
              <>
                <div className="verifier-live-icon pending">
                  <Clock3
                    size={22}
                  />
                </div>

                <div>
                  <strong>
                    Waiting for holder
                  </strong>

                  <p>
                    The holder must inspect the
                    request, approve it and submit
                    the zero-knowledge presentation.
                  </p>

                  {polling && (
                    <span className="verifier-polling">
                      <Loader2
                        size={14}
                        className="spin-icon"
                      />

                      Checking request state...
                    </span>
                  )}
                </div>
              </>
            )}

            {request.status
              === "CONSUMED" && (
              <>
                <div className="verifier-live-icon success">
                  <CheckCircle2
                    size={22}
                  />
                </div>

                <div>
                  <strong>
                    Presentation accepted
                  </strong>

                  <p>
                    The verifier atomically
                    consumed the request and
                    persisted the final
                    VerificationResultV1.
                  </p>
                </div>
              </>
            )}

            {request.status
              === "EXPIRED" && (
              <>
                <div className="verifier-live-icon danger">
                  <XCircle
                    size={22}
                  />
                </div>

                <div>
                  <strong>
                    Request expired
                  </strong>

                  <p>
                    Create a new request to
                    continue verification.
                  </p>
                </div>
              </>
            )}
          </div>

          <RequestDetails
            request={
              request
            }
          />

          <div className="verifier-share-card">
            <div>
              <span className="verifier-label">
                Share this request ID with the holder
              </span>

              <code>
                {request.request_id}
              </code>
            </div>

            <button
              type="button"
              className="secondary-button"
              onClick={
                () => {
                  void handleCopy();
                }
              }
            >
              {copied ? (
                <>
                  <Check
                    size={16}
                  />

                  Copied
                </>
              ) : (
                <>
                  <Clipboard
                    size={16}
                  />

                  Copy Request ID
                </>
              )}
            </button>
          </div>

          {request.status
            === "CONSUMED" && (
            <section className="verifier-f13-section">
              <div className="verifier-section-heading">
                <div>
                  <span className="section-kicker">
                    Step 3
                  </span>

                  <h3>
                    Verification result
                  </h3>

                  <p>
                    This is the exact safe
                    VerificationResultV1 persisted
                    by the verifier when the
                    request was consumed.
                  </p>
                </div>
              </div>

              {resultLoading && (
                <div className="verification-result-loading">
                  <Loader2
                    size={22}
                    className="spin-icon"
                  />

                  <div>
                    <strong>
                      Retrieving verification result
                    </strong>

                    <p>
                      Reading the verifier's
                      persisted result.
                    </p>
                  </div>
                </div>
              )}

              {!resultLoading
                && resultError && (
                <ErrorState
                  title="Verification result unavailable"
                  message={
                    resultError
                  }
                  onRetry={
                    () => {
                      void handleRefreshResult();
                    }
                  }
                  retryLabel="Refresh Verification Result"
                  compact
                />
              )}

              {!resultLoading
                && verificationResult && (
                <VerificationResult
                  result={
                    verificationResult
                      .result
                  }
                />
              )}

              {!resultLoading
                && !verificationResult
                && !resultError && (
                <button
                  type="button"
                  className="secondary-button"
                  onClick={
                    () => {
                      void handleRefreshResult();
                    }
                  }
                >
                  <RefreshCw
                    size={16}
                  />

                  Load Verification Result
                </button>
              )}
            </section>
          )}
        </section>
      )}

      <section className="verifier-privacy-note">
        <ShieldCheck
          size={18}
        />

        <div>
          <strong>
            Privacy-preserving verification
          </strong>

          <p>
            The browser never receives the
            holder's credentials, hidden link
            secret, witness material or raw
            zero-knowledge presentation.
          </p>
        </div>
      </section>
    </PageShell>
  );
}
