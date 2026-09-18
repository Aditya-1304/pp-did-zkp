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
import VerificationResultEmpty from "../components/VerificationResultEmpty";
import ErrorState from "../components/ErrorState";

import {
  createVerificationRequest,
  getVerificationRequest,
  getVerificationResult,
} from "../api/verifier";

import type {
  CreateVerificationRequestInput,
  VerificationRequestStatusResponse,
  VerificationResultResponse,
} from "../types/verifier";

const DEFAULT_POLICY: CreateVerificationRequestInput = {
  minimum_education_level: 6,
  maximum_education_level: 8,
  minimum_annual_income: 500000,
  require_current_validity: true,
  require_same_holder_binding: true,
};

const POLL_INTERVAL_MS = 3000;

function formatDate(
  value: string | undefined,
): string {
  if (!value) {
    return "Not available";
  }

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return value;
  }

  return date.toLocaleString();
}

function formatIncome(
  value: number | undefined,
): string {
  if (value === undefined) {
    return "Not available";
  }

  return `₹${value.toLocaleString("en-IN")}`;
}

function getStatusLabel(
  status: VerificationRequestStatusResponse["status"],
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
  status: VerificationRequestStatusResponse["status"],
): "success" | "danger" | "neutral" {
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
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  );
}

function RequestDetails({
  request,
}: {
  request: VerificationRequestStatusResponse;
}) {
  return (
    <div className="verifier-request-details">
      <div className="verifier-request-id-card">
        <span className="verifier-label">
          Verification Request ID
        </span>

        <code>{request.request_id}</code>
      </div>

      <div className="verifier-detail-grid">
        <div className="verifier-detail-card">
          <span>Created</span>

          <strong>
            {formatDate(request.created_at)}
          </strong>
        </div>

        <div className="verifier-detail-card">
          <span>Expires</span>

          <strong>
            {formatDate(request.expires_at)}
          </strong>
        </div>

        <div className="verifier-detail-card">
          <span>Verifier DID</span>

          <code>
            {request.verifier_did ??
              "Not available"}
          </code>
        </div>

        <div className="verifier-detail-card">
          <span>Audience</span>

          <code>
            {request.audience ??
              "Not available"}
          </code>
        </div>
      </div>

      <div className="verifier-policy-card">
        <div className="verifier-policy-heading">
          <ShieldCheck size={18} />

          <div>
            <strong>
              Verification Policy
            </strong>

            <span>
              These requirements are stored in the
              verifier request.
            </span>
          </div>
        </div>

        <div className="verifier-policy-list">
          <PolicyRow
            label="Education"
            value={
              request.policy
                ? `ISCED ${request.policy.minimum_education_level}-${request.policy.maximum_education_level}`
                : "Configured by verifier"
            }
          />

          <PolicyRow
            label="Minimum annual income"
            value={
              request.policy
                ? formatIncome(
                    request.policy.minimum_annual_income,
                  )
                : "Configured by verifier"
            }
          />

          <PolicyRow
            label="Current validity"
            value={
              request.policy
                ? request.policy
                    .require_current_validity
                  ? "Required"
                  : "Not required"
                : "Configured by verifier"
            }
          />

          <PolicyRow
            label="Same-holder binding"
            value={
              request.policy
                ? request.policy
                    .require_same_holder_binding
                  ? "Required"
                  : "Not required"
                : "Configured by verifier"
            }
          />
        </div>
      </div>
    </div>
  );
}

export default function Verifier() {
  const [policy, setPolicy] =
    useState<CreateVerificationRequestInput>(
      DEFAULT_POLICY,
    );

  const [request, setRequest] =
    useState<VerificationRequestStatusResponse | null>(
      null,
    );

  const [verificationResult, setVerificationResult] =
    useState<VerificationResultResponse | null>(
      null,
    );

  const [resultLoading, setResultLoading] =
    useState(false);

  const [loading, setLoading] =
    useState(false);

  const [polling, setPolling] =
    useState(false);

  const [error, setError] =
    useState<string | null>(null);

  const [copied, setCopied] =
    useState(false);

  const pollTimer =
    useRef<number | null>(null);

  const stopPolling = useCallback(() => {
    if (pollTimer.current !== null) {
      window.clearInterval(
        pollTimer.current,
      );

      pollTimer.current = null;
    }

    setPolling(false);
  }, []);

  /*
   * F13:
   * Retrieve the final verification result
   * through the API abstraction.
   *
   * No verification logic is implemented
   * inside React.
   */
  const loadVerificationResult =
    useCallback(
      async (requestId: string) => {
        setResultLoading(true);
        setError(null);

        try {
          const result =
            await getVerificationResult(
              requestId,
            );

          setVerificationResult(result);

          return result;
        } catch (err) {
          const message =
            err instanceof Error
              ? err.message
              : "Unable to retrieve verification result.";

          setError(message);

          return null;
        } finally {
          setResultLoading(false);
        }
      },
      [],
    );

  const refreshRequest = useCallback(
    async (requestId: string) => {
      try {
        const updated =
          await getVerificationRequest(
            requestId,
          );

        setRequest(updated);

        if (
          updated.status === "CONSUMED" ||
          updated.status === "EXPIRED"
        ) {
          stopPolling();

          /*
           * Once the verifier reports CONSUMED,
           * retrieve the final verification result.
           */
          if (
            updated.status === "CONSUMED"
          ) {
            void loadVerificationResult(
              updated.request_id,
            );
          }
        }

        return updated;
      } catch (err) {
        const message =
          err instanceof Error
            ? err.message
            : "Unable to retrieve verification request.";

        setError(message);

        return null;
      }
    },
    [
      loadVerificationResult,
      stopPolling,
    ],
  );

  const startPolling = useCallback(
    (requestId: string) => {
      stopPolling();

      setPolling(true);

      pollTimer.current =
        window.setInterval(() => {
          void refreshRequest(requestId);
        }, POLL_INTERVAL_MS);
    },
    [
      refreshRequest,
      stopPolling,
    ],
  );

  useEffect(() => {
    return () => {
      if (pollTimer.current !== null) {
        window.clearInterval(
          pollTimer.current,
        );
      }
    };
  }, []);

  const handleCreateRequest =
    async () => {
      setLoading(true);
      setError(null);
      setCopied(false);
      setVerificationResult(null);

      stopPolling();

      try {
        const created =
          await createVerificationRequest(
            policy,
          );

        setRequest(created);

        if (
          created.status === "ISSUED"
        ) {
          startPolling(
            created.request_id,
          );
        }

        /*
         * This is mainly defensive.
         * Normally a newly created request
         * should be ISSUED.
         */
        if (
          created.status === "CONSUMED"
        ) {
          void loadVerificationResult(
            created.request_id,
          );
        }
      } catch (err) {
        const message =
          err instanceof Error
            ? err.message
            : "Unable to create verification request.";

        setError(message);
      } finally {
        setLoading(false);
      }
    };

  const handleRefresh = async () => {
    if (!request) {
      return;
    }

    setError(null);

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

  const handleCopy = async () => {
    if (!request) {
      return;
    }

    try {
      await navigator.clipboard.writeText(
        request.request_id,
      );

      setCopied(true);

      window.setTimeout(() => {
        setCopied(false);
      }, 2000);
    } catch {
      setError(
        "Unable to copy the request ID.",
      );
    }
  };

  const handleCreateAnother = () => {
    stopPolling();

    setRequest(null);
    setVerificationResult(null);
    setError(null);
    setCopied(false);
    setResultLoading(false);
  };

  const requestExists =
    request !== null;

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
            The verifier defines the policy and
            creates the request. The holder later
            receives the request and decides whether
            to generate a zero-knowledge proof.
          </p>
        </div>
      </section>

      {!requestExists && (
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
                Configure only the policy
                requirements supported by the
                verification protocol.
              </p>
            </div>
          </div>

          <div className="verifier-form-card">
            <div className="verifier-form-grid">
              <label className="verifier-field">
                <span>
                  Minimum education level
                </span>

                <select
                  value={
                    policy.minimum_education_level
                  }
                  onChange={(event) => {
                    const value =
                      Number(
                        event.target.value,
                      );

                    setPolicy((current) => ({
                      ...current,
                      minimum_education_level:
                        value,
                      maximum_education_level:
                        Math.max(
                          value,
                          current.maximum_education_level,
                        ),
                    }));
                  }}
                >
                  <option value={6}>
                    ISCED 6
                  </option>

                  <option value={7}>
                    ISCED 7
                  </option>

                  <option value={8}>
                    ISCED 8
                  </option>
                </select>
              </label>

              <label className="verifier-field">
                <span>
                  Maximum education level
                </span>

                <select
                  value={
                    policy.maximum_education_level
                  }
                  onChange={(event) => {
                    const value =
                      Number(
                        event.target.value,
                      );

                    setPolicy((current) => ({
                      ...current,
                      maximum_education_level:
                        Math.max(
                          current.minimum_education_level,
                          value,
                        ),
                    }));
                  }}
                >
                  <option value={6}>
                    ISCED 6
                  </option>

                  <option value={7}>
                    ISCED 7
                  </option>

                  <option value={8}>
                    ISCED 8
                  </option>
                </select>
              </label>

              <label className="verifier-field">
                <span>
                  Minimum annual income
                </span>

                <div className="verifier-input-prefix">
                  <span>₹</span>

                  <input
                    type="number"
                    min="0"
                    step="10000"
                    value={
                      policy.minimum_annual_income
                    }
                    onChange={(event) => {
                      const value =
                        Number(
                          event.target.value,
                        );

                      setPolicy((current) => ({
                        ...current,
                        minimum_annual_income:
                          Number.isFinite(
                            value,
                          )
                            ? Math.max(
                                0,
                                value,
                              )
                            : 0,
                      }));
                    }}
                  />
                </div>
              </label>
            </div>

            <div className="verifier-toggle-list">
              <label className="verifier-toggle">
                <input
                  type="checkbox"
                  checked={
                    policy.require_current_validity
                  }
                  onChange={(event) => {
                    setPolicy((current) => ({
                      ...current,
                      require_current_validity:
                        event.target.checked,
                    }));
                  }}
                />

                <span>
                  <strong>
                    Require current credential
                    validity
                  </strong>

                  <small>
                    Education and employment
                    credentials must be valid on the
                    verification day.
                  </small>
                </span>
              </label>

              <label className="verifier-toggle">
                <input
                  type="checkbox"
                  checked={
                    policy.require_same_holder_binding
                  }
                  onChange={(event) => {
                    setPolicy((current) => ({
                      ...current,
                      require_same_holder_binding:
                        event.target.checked,
                    }));
                  }}
                />

                <span>
                  <strong>
                    Require same-holder binding
                  </strong>

                  <small>
                    The education and employment
                    credentials must prove the same
                    hidden holder binding.
                  </small>
                </span>
              </label>
            </div>

            <div className="verifier-policy-preview">
              <ShieldCheck size={18} />

              <div>
                <strong>
                  Request policy
                </strong>

                <span>
                  ISCED{" "}
                  {policy.minimum_education_level}
                  -
                  {policy.maximum_education_level}
                  {" · "}
                  {formatIncome(
                    policy.minimum_annual_income,
                  )}
                  {" · "}
                  current validity{" "}
                  {policy.require_current_validity
                    ? "required"
                    : "not required"}
                  {" · "}
                  same-holder binding{" "}
                  {policy.require_same_holder_binding
                    ? "required"
                    : "not required"}
                </span>
              </div>
            </div>

            <button
              type="button"
              className="primary-button verifier-create-button"
              onClick={() =>
                void handleCreateRequest()
              }
              disabled={loading}
            >
              {loading ? (
                <>
                  <Loader2
                    size={17}
                    className="spin-icon"
                  />

                  Creating Request...
                </>
              ) : (
                <>
                  <FileCheck2 size={17} />

                  Create Verification Request
                </>
              )}
            </button>
          </div>
        </section>
      )}

      {/*
       * F16:
       * Request-level errors are shown here.
       *
       * Result retrieval errors are handled
       * inside Step 3 so the same error is not
       * displayed twice.
       */}
      {error &&
        request?.status !== "CONSUMED" && (
          <section className="section-block compact">
            <ErrorState
              title="Verifier request error"
              message={error}
              onRetry={
                request
                  ? () => {
                      void handleRefresh();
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
                  label={getStatusLabel(
                    request.status,
                  )}
                  tone={getStatusTone(
                    request.status,
                  )}
                />
              </div>

              <p>
                {request.status === "ISSUED"
                  ? "Share the request ID with the holder. The portal will automatically check for a presentation."
                  : request.status === "CONSUMED"
                    ? "The holder has submitted a presentation. The request has been consumed by the verifier."
                    : "This verification request has expired and can no longer be used."}
              </p>
            </div>

            <div className="verifier-request-actions">
              <button
                type="button"
                className="secondary-button"
                onClick={() =>
                  void handleRefresh()
                }
                disabled={polling}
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
            {request.status === "ISSUED" && (
              <>
                <div className="verifier-live-icon pending">
                  <Clock3 size={22} />
                </div>

                <div>
                  <strong>
                    Waiting for holder
                  </strong>

                  <p>
                    The verifier is waiting for
                    the holder wallet to inspect the
                    request, obtain consent and
                    submit a proof.
                  </p>

                  {polling && (
                    <span className="verifier-polling">
                      <Loader2
                        size={14}
                        className="spin-icon"
                      />

                      Checking request status
                      automatically...
                    </span>
                  )}
                </div>
              </>
            )}

            {request.status ===
              "CONSUMED" && (
              <>
                <div className="verifier-live-icon success">
                  <CheckCircle2 size={22} />
                </div>

                <div>
                  <strong>
                    Presentation received
                  </strong>

                  <p>
                    The request has moved to
                    CONSUMED. The verifier result is
                    being retrieved below.
                  </p>
                </div>
              </>
            )}

            {request.status === "EXPIRED" && (
              <>
                <div className="verifier-live-icon danger">
                  <XCircle size={22} />
                </div>

                <div>
                  <strong>
                    Request expired
                  </strong>

                  <p>
                    This request is no longer
                    available for presentation. Create
                    a fresh verification request.
                  </p>
                </div>
              </>
            )}
          </div>

          <RequestDetails
            request={request}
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
              onClick={() =>
                void handleCopy()
              }
            >
              {copied ? (
                <>
                  <Check size={16} />
                  Copied
                </>
              ) : (
                <>
                  <Clipboard size={16} />
                  Copy Request ID
                </>
              )}
            </button>
          </div>

          {request.status === "CONSUMED" && (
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
                    The final result is returned by
                    the verifier backend after the
                    holder's presentation has been
                    verified.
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
                      Waiting for the verifier backend
                      to return the final verification
                      result.
                    </p>
                  </div>
                </div>
              )}

              {/*
               * F16:
               * Result retrieval errors are shown
               * inside the result section.
               */}
              {!resultLoading &&
                error &&
                request.status === "CONSUMED" && (
                  <ErrorState
                    title="Verification result unavailable"
                    message={error}
                    onRetry={() => {
                      void handleRefreshResult();
                    }}
                    retryLabel="Refresh Verification Result"
                    compact
                  />
                )}

              {!resultLoading &&
                verificationResult && (
                  <VerificationResult
                    result={
                      verificationResult.result
                    }
                    proofGenerationMs={
                      verificationResult.proof_generation_ms
                    }
                  />
                )}

              {!resultLoading &&
                !verificationResult &&
                !error && (
                  <VerificationResultEmpty />
                )}

              {!resultLoading &&
                !verificationResult &&
                !error && (
                  <button
                    type="button"
                    className="secondary-button"
                    onClick={() =>
                      void handleRefreshResult()
                    }
                  >
                    <RefreshCw size={16} />

                    Refresh Verification Result
                  </button>
                )}
            </section>
          )}
        </section>
      )}

      <section className="verifier-privacy-note">
        <ShieldCheck size={18} />

        <div>
          <strong>
            Privacy-preserving verification
          </strong>

          <p>
            Creating a verification request does not
            request the holder's raw credentials. The
            holder later decides whether to generate a
            zero-knowledge proof satisfying the stored
            policy.
          </p>
        </div>
      </section>
    </PageShell>
  );
}