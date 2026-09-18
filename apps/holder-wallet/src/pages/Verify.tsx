import {
  useState,
} from "react";

import {
  approveAndCreatePresentation,
  cancelVerificationFlow,
  inspectVerificationRequest,
} from "../api";

import type {
  ApproveVerificationResponse,
  InspectVerificationResponse,
} from "../types";

import ConsentPanel from "../components/ConsentPanel";
import ProofGenerationPanel from "../components/ProofGenerationPanel";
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

  return "The verification operation could not be completed.";
}

export default function Verify({
  verifierUrl,
  universityUrl,
  employerUrl,
}: VerifyProps) {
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
      "Authenticating the verification request...",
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
    setBusyMessage(
      "Declining the verification request...",
    );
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
      setBusyMessage(null);
    }
  };

  const approve = async () => {
    if (!inspection) {
      return;
    }

    setBusy(true);
    setBusyMessage(
      "Generating compound zero-knowledge proof...",
    );
    setError(null);
    setVerification(null);

    try {
      /*
       * IMPORTANT:
       *
       * Proof generation remains inside the
       * existing Rust/Tauri backend command.
       *
       * React receives only the safe
       * ApproveVerificationResponse after the
       * backend completes.
       *
       * React never receives:
       * - raw credentials
       * - holder_link_secret
       * - private keys
       * - witness material
       * - raw ZKP presentation bytes
       */
      const response =
        await approveAndCreatePresentation(
          inspection.flow_id,
        );

      setVerification(response);
      setInspection(null);
    } catch (value) {
      setError(
        formatError(value),
      );
    } finally {
      setBusy(false);
      setBusyMessage(null);
    }
  };

  const resetVerification = () => {
    setRequestId("");
    setInspection(null);
    setVerification(null);
    setError(null);
    setBusyMessage(null);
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
          Review a signed verification request
          before allowing your wallet to generate
          a privacy-preserving proof.
        </p>
      </section>

      {!inspection &&
        !verification &&
        !busy && (
          <section className="verification-request-panel">
            <div className="verification-request-header">
              <div>
                <span className="section-kicker">
                  STEP 1
                </span>

                <h3>
                  Inspect a Verification Request
                </h3>

                <p>
                  Enter the request ID provided by
                  the verifier. The wallet will
                  authenticate the request before
                  showing its policy.
                </p>
              </div>

              <StatusBadge
                label="WAITING FOR REQUEST"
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
                  onKeyDown={(event) => {
                    if (
                      event.key === "Enter"
                    ) {
                      void inspectRequest();
                    }
                  }}
                  placeholder="Enter request ID"
                  className="mono"
                  autoComplete="off"
                  spellCheck={false}
                />
              </label>

              <button
                type="button"
                className="primary-button request-button"
                disabled={
                  busy ||
                  !requestId.trim()
                }
                onClick={() =>
                  void inspectRequest()
                }
              >
                Inspect Request
              </button>
            </div>
          </section>
        )}

      {busy &&
        !inspection && (
          <ProofGenerationPanel
            message={
              busyMessage ??
              "Processing the verification..."
            }
          />
        )}

      {busy &&
        inspection && (
          <ProofGenerationPanel
            message={
              busyMessage ??
              "Processing the verification..."
            }
          />
        )}

      {error && (
        <div
          className="error-box large-error"
          role="alert"
        >
          {error}
        </div>
      )}

      {inspection &&
        !busy && (
          <>
            <section className="request-inspection-panel">
              <div className="inspection-header">
                <div>
                  <span className="section-kicker">
                    STEP 2
                  </span>

                  <h3>
                    Request Authenticated
                  </h3>

                  <p>
                    The wallet authenticated the
                    signed verifier request and
                    resolved the issuer definitions.
                  </p>
                </div>

                <StatusBadge
                  label="REQUEST AUTHENTICATED"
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
                    Expiry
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
                <div>
                  <span className="section-kicker">
                    STEP 3
                  </span>

                  <h3>
                    Requested Policy
                  </h3>
                </div>

                <StatusBadge
                  label="REVIEW REQUIRED"
                  tone="warning"
                />
              </div>

              <div className="policy-grid">
                <div className="policy-item">
                  <span>
                    Education
                  </span>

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
                    Income
                  </span>

                  <strong>
                    ≥ ₹
                    {new Intl.NumberFormat(
                      "en-IN",
                    ).format(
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

            <section className="request-inspection-panel">
              <div className="inspection-header">
                <div>
                  <span className="section-kicker">
                    ISSUER CONTEXT
                  </span>

                  <h3>
                    Credential Issuers
                  </h3>

                  <p>
                    These issuer identities are part
                    of the authenticated request
                    context.
                  </p>
                </div>
              </div>

              <div className="inspection-grid">
                <div className="inspection-item">
                  <span>
                    Education Issuer DID
                  </span>

                  <strong className="mono">
                    {
                      inspection.inspection
                        .education_issuer_did
                    }
                  </strong>
                </div>

                <div className="inspection-item">
                  <span>
                    Employment Issuer DID
                  </span>

                  <strong className="mono">
                    {
                      inspection.inspection
                        .employment_issuer_did
                    }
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
        <>
          <VerificationResult
            result={
              verification.result
            }
            proofGenerationMs={
              verification.proof_generation_ms
            }
          />

          <div className="button-row">
            <button
              type="button"
              className="secondary-button"
              onClick={
                resetVerification
              }
            >
              Verify Another Request
            </button>
          </div>
        </>
      )}
    </div>
  );
}