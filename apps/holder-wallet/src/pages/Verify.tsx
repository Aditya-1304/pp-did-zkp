import {
  useState,
} from "react";

import {
  approveAndCreatePresentation,
  cancelVerificationFlow,
  createDemoVerificationRequest,
  inspectVerificationRequest,
} from "../api";

import type {
  ApproveVerificationResponse,
  InspectVerificationResponse,
} from "../types";

import ConsentPanel from "../components/ConsentPanel";
import VerificationResult from "../components/VerificationResult";
import StatusBadge from "../components/StatusBadge";

type VerifyProps = {
  verifierUrl: string;
  universityUrl: string;
  employerUrl: string;
};

function formatUnixTime(
  value: number,
): string {
  return new Date(
    value * 1000,
  ).toLocaleString();
}

function formatEpochDay(
  value: number,
): string {
  return new Date(
    value * 86_400_000,
  )
    .toISOString()
    .slice(0, 10);
}

function formatNumber(
  value: number,
): string {
  return new Intl.NumberFormat(
    "en-IN",
  ).format(value);
}

function formatError(
  value: unknown,
): string {
  if (
    typeof value === "object" &&
    value !== null
  ) {
    const error =
      value as {
        code?: string;
        message?: string;
      };

    if (
      error.code &&
      error.message
    ) {
      return `${error.code}: ${error.message}`;
    }

    if (error.message) {
      return error.message;
    }
  }

  if (typeof value === "string") {
    return value;
  }

  return "The operation could not be completed.";
}

export default function Verify({
  verifierUrl,
  universityUrl,
  employerUrl,
}: VerifyProps) {
  const [threshold, setThreshold] =
    useState("800000");

  const [requestId, setRequestId] =
    useState("");

  const [inspection, setInspection] =
    useState<InspectVerificationResponse | null>(
      null,
    );

  const [verification, setVerification] =
    useState<ApproveVerificationResponse | null>(
      null,
    );

  const [busy, setBusy] =
    useState(false);

  const [busyMessage, setBusyMessage] =
    useState<string | null>(null);

  const [error, setError] =
    useState<string | null>(null);

  const createRequest = async () => {
    const parsed = Number(
      threshold,
    );

    if (
      !Number.isSafeInteger(parsed) ||
      parsed < 0
    ) {
      setError(
        "Income threshold must be a non-negative safe integer.",
      );

      return;
    }

    setBusy(true);
    setBusyMessage(
      "Creating signed verification request...",
    );
    setError(null);
    setInspection(null);
    setVerification(null);

    try {
      const response =
        await createDemoVerificationRequest(
          {
            verifier_base_url:
              verifierUrl,
            minimum_annual_income_inr:
              parsed,
          },
        );

      setRequestId(
        response.request_id,
      );
    } catch (value) {
      setError(
        formatError(value),
      );
    } finally {
      setBusy(false);
      setBusyMessage(null);
    }
  };

  const inspectRequest = async () => {
    const normalizedId =
      requestId.trim();

    if (!normalizedId) {
      setError(
        "Enter a verification request ID.",
      );

      return;
    }

    setBusy(true);
    setBusyMessage(
      "Authenticating the verification request and issuer definitions...",
    );
    setError(null);
    setInspection(null);
    setVerification(null);

    try {
      const response =
        await inspectVerificationRequest(
          {
            verifier_base_url:
              verifierUrl,
            request_id:
              normalizedId,
            university_base_url:
              universityUrl,
            employer_base_url:
              employerUrl,
          },
        );

      setInspection(response);
    } catch (value) {
      setError(
        formatError(value),
      );
    } finally {
      setBusy(false);
      setBusyMessage(null);
    }
  };

  const decline = async () => {
    if (!inspection) {
      return;
    }

    setBusy(true);
    setError(null);

    try {
      await cancelVerificationFlow(
        inspection.flow_id,
      );

      setInspection(null);
    } catch (value) {
      setError(
        formatError(value),
      );
    } finally {
      setBusy(false);
    }
  };

  const approve = async () => {
    if (!inspection) {
      return;
    }

    setBusy(true);
    setBusyMessage(
      "Generating the compound zero-knowledge proof locally...",
    );
    setError(null);

    try {
      const response =
        await approveAndCreatePresentation(
          inspection.flow_id,
        );

      setVerification(response);
      setInspection(null);
    } catch (value) {
      setInspection(null);

      setError(
        formatError(value),
      );
    } finally {
      setBusy(false);
      setBusyMessage(null);
    }
  };

  return (
    <div className="page">
      <section className="page-header">
        <span className="section-kicker">
          PRIVATE VERIFICATION
        </span>

        <h2>
          Verify privately
        </h2>

        <p>
          Authenticate a signed verifier request,
          review its policy, and approve a
          privacy-preserving proof.
        </p>
      </section>

      <section className="verification-request-panel">
        <div className="verification-request-header">
          <div>
            <h3>
              Verification Request
            </h3>

            <p>
              Enter the signed request ID
              received from the verifier.
            </p>
          </div>

          <StatusBadge
            label="REQUEST BASED"
            tone="info"
          />
        </div>

        <div className="request-input-row">
          <label className="form-label">
            Verification Request ID

            <input
              value={requestId}
              onChange={(event) =>
                setRequestId(
                  event.target.value,
                )
              }
              placeholder="request-id"
              className="mono"
            />
          </label>

          <button
            type="button"
            className="primary-button request-button"
            disabled={busy}
            onClick={() =>
              void inspectRequest()
            }
          >
            Inspect Request
          </button>
        </div>
      </section>

      <section className="developer-demo-panel">
        <div>
          <span className="section-kicker">
            DEMO UTILITY
          </span>

          <h3>
            Create signed demo request
          </h3>

          <p>
            This temporary development utility
            creates a real signed verification
            request using the existing backend
            command.
          </p>
        </div>

        <div className="demo-request-controls">
          <label className="form-label">
            Minimum annual income (INR)

            <input
              inputMode="numeric"
              value={threshold}
              onChange={(event) =>
                setThreshold(
                  event.target.value,
                )
              }
            />
          </label>

          <button
            type="button"
            className="secondary-button"
            disabled={busy}
            onClick={() =>
              void createRequest()
            }
          >
            Create Signed Demo Request
          </button>
        </div>
      </section>

      {busyMessage && (
        <section className="proof-loading-panel">
          <div className="loader" />

          <div>
            <strong>
              {busyMessage}
            </strong>

            <p>
              The wallet is processing the
              operation locally.
            </p>
          </div>
        </section>
      )}

      {error && (
        <div className="error-box large-error">
          {error}
        </div>
      )}

      {inspection && (
        <>
          <section className="request-inspection-panel">
            <div className="inspection-header">
              <div>
                <span className="section-kicker">
                  AUTHENTICATED REQUEST
                </span>

                <h3>
                  Verification policy
                </h3>
              </div>

              <StatusBadge
                label="AUTHENTICATED"
                tone="success"
              />
            </div>

            <div className="inspection-grid">
              <div className="inspection-item">
                <span>
                  Request ID
                </span>

                <strong className="mono">
                  {
                    inspection.inspection
                      .request_id
                  }
                </strong>
              </div>

              <div className="inspection-item">
                <span>
                  Verifier DID
                </span>

                <strong className="mono">
                  {
                    inspection.inspection
                      .verifier_did
                  }
                </strong>
              </div>

              <div className="inspection-item">
                <span>
                  Audience
                </span>

                <strong className="mono">
                  {
                    inspection.inspection
                      .audience
                  }
                </strong>
              </div>

              <div className="inspection-item">
                <span>
                  Policy
                </span>

                <strong>
                  {
                    inspection.inspection
                      .policy_id
                  }{" "}
                  v
                  {
                    inspection.inspection
                      .policy_version
                  }
                </strong>
              </div>

              <div className="inspection-item">
                <span>
                  Created
                </span>

                <strong>
                  {formatUnixTime(
                    inspection
                      .inspection
                      .created_at,
                  )}
                </strong>
              </div>

              <div className="inspection-item">
                <span>
                  Expires
                </span>

                <strong>
                  {formatUnixTime(
                    inspection
                      .inspection
                      .expires_at,
                  )}
                </strong>
              </div>

              <div className="inspection-item">
                <span>
                  Verification Day
                </span>

                <strong>
                  {formatEpochDay(
                    inspection
                      .inspection
                      .verification_day,
                  )}
                </strong>
              </div>
            </div>
          </section>

          <section className="policy-panel">
            <div className="policy-heading">
              <span className="section-kicker">
                REQUEST POLICY
              </span>

              <h3>
                What must be proven
              </h3>
            </div>

            <div className="policy-grid">
              <div className="policy-item">
                <span>Education</span>

                <strong>
                  ISCED{" "}
                  {
                    inspection.inspection
                      .minimum_isced_level
                  }
                  –
                  {
                    inspection.inspection
                      .maximum_isced_level
                  }
                </strong>
              </div>

              <div className="policy-item">
                <span>
                  Annual Income
                </span>

                <strong>
                  ≥ ₹
                  {formatNumber(
                    inspection
                      .inspection
                      .minimum_annual_income_inr,
                  )}
                </strong>
              </div>

              <div className="policy-item">
                <span>
                  Current Validity
                </span>

                <strong>
                  {inspection
                    .inspection
                    .require_current_validity
                    ? "Required"
                    : "Not required"}
                </strong>
              </div>

              <div className="policy-item">
                <span>
                  Same Holder Binding
                </span>

                <strong>
                  {inspection
                    .inspection
                    .require_same_holder_binding
                    ? "Required"
                    : "Not required"}
                </strong>
              </div>
            </div>
          </section>

          <ConsentPanel
            inspection={
              inspection.inspection
            }
            busy={busy}
            onDecline={() =>
              void decline()
            }
            onApprove={() =>
              void approve()
            }
          />
        </>
      )}

      {verification && (
        <VerificationResult
          result={verification.result}
          proofGenerationMs={
            verification.proof_generation_ms
          }
        />
      )}
    </div>
  );
}