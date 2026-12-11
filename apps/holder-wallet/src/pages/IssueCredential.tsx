import {
  useState,
} from "react";

import {
  cancelIssuanceFlow,
  completeIssuance,
  startIssuance,
} from "../api";

import type {
  IssuanceKind,
  StartIssuanceResponse,
} from "../types";
import Icon from "../components/Icon";

type IssueCredentialProps = {
  universityUrl: string;
  employerUrl: string;
  onChanged: () => Promise<void>;
};

type IssuanceStage =
  | "authenticate"
  | "session_ready"
  | "issuing"
  | "stored";

type IssuanceCardProps = {
  title: string;
  description: string;
  kind: IssuanceKind;
  issuerUrl: string;
  subjectPlaceholder: string;
  onChanged: () => Promise<void>;
};

function formatUnixTime(
  value: number,
): string {
  return new Date(
    value * 1000,
  ).toLocaleString();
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

  return "The issuance operation could not be completed.";
}

function getStageIndex(
  stage: IssuanceStage,
): number {
  const stages: IssuanceStage[] = [
    "authenticate",
    "session_ready",
    "issuing",
    "stored",
  ];

  return stages.indexOf(
    stage,
  );
}

function getStageState(
  currentStage: IssuanceStage,
  targetStage: IssuanceStage,
):
  | "active"
  | "complete"
  | "pending" {
  const currentIndex =
    getStageIndex(
      currentStage,
    );

  const targetIndex =
    getStageIndex(
      targetStage,
    );

  if (
    currentIndex >
    targetIndex
  ) {
    return "complete";
  }

  if (
    currentIndex ===
    targetIndex
  ) {
    return "active";
  }

  return "pending";
}

function Stage({
  number,
  title,
  description,
  state,
}: {
  number: number;
  title: string;
  description: string;

  state:
    | "active"
    | "complete"
    | "pending";
}) {
  return (
    <div
      className={`issuance-stage ${state}`}
    >
      <div className="issuance-stage-marker">
        {state === "complete"
          ? "✓"
          : number}
      </div>

      <div className="issuance-stage-copy">
        <strong>
          {title}
        </strong>

        <small>
          {description}
        </small>
      </div>
    </div>
  );
}

function IssuanceCard({
  title,
  description,
  kind,
  issuerUrl,
  subjectPlaceholder,
  onChanged,
}: IssuanceCardProps) {
  const [
    subject,
    setSubject,
  ] =
    useState("");

  const [
    authCode,
    setAuthCode,
  ] =
    useState("");

  const [
    pending,
    setPending,
  ] =
    useState<
      StartIssuanceResponse
      | null
    >(null);

  const [
    stage,
    setStage,
  ] =
    useState<IssuanceStage>(
      "authenticate",
    );

  const [
    busy,
    setBusy,
  ] =
    useState(false);

  const [
    message,
    setMessage,
  ] =
    useState<
      string | null
    >(null);

  const [
    error,
    setError,
  ] =
    useState<
      string | null
    >(null);

  const clearFeedback =
    () => {
      setError(null);
      setMessage(null);
    };

  const begin =
    async () => {
      clearFeedback();

      const trimmedSubject =
        subject.trim();

      const trimmedAuthCode =
        authCode.trim();

      if (!trimmedSubject) {
        setError(
          "Enter a local subject reference.",
        );

        return;
      }

      if (!trimmedAuthCode) {
        setError(
          "Enter the demo authentication code.",
        );

        return;
      }

      setBusy(true);

      setStage(
        "authenticate",
      );

      try {
        const response =
          await startIssuance({
            kind,

            issuer_base_url:
              issuerUrl,

            local_subject_ref:
              trimmedSubject,

            demo_auth_code:
              trimmedAuthCode,
          });

        /*
         * Authentication material is no longer needed
         * by React once Rust accepts the request.
         */
        setAuthCode("");

        setPending(
          response,
        );

        setStage(
          "session_ready",
        );

        setMessage(
          "Issuer authentication succeeded. The issuance session is ready.",
        );
      } catch (value) {
        setStage(
          "authenticate",
        );

        setAuthCode("");

        setError(
          formatError(
            value,
          ),
        );
      } finally {
        setBusy(false);
      }
    };

  const complete =
    async () => {
      if (!pending) {
        return;
      }

      clearFeedback();

      setBusy(true);

      setStage(
        "issuing",
      );

      try {
        const response =
          await completeIssuance(
            pending.flow_id,
          );

        setPending(
          null,
        );

        setStage(
          "stored",
        );

        setMessage(
          `Credential stored successfully. Record ${response.created_record_id} is now available in the local wallet.`,
        );

        await onChanged();
      } catch (value) {
        /*
         * complete_issuance consumes the pending Rust
         * flow before performing the network/crypto step.
         *
         * Therefore this flow_id cannot safely be reused.
         */
        setPending(
          null,
        );

        setStage(
          "authenticate",
        );

        setError(
          `${formatError(
            value,
          )} The issuance flow has ended. Authenticate again to start a new issuance session.`,
        );
      } finally {
        setBusy(false);
      }
    };

  const cancel =
    async () => {
      if (!pending) {
        return;
      }

      clearFeedback();

      setBusy(true);

      try {
        await cancelIssuanceFlow(
          pending.flow_id,
        );

        setPending(
          null,
        );

        setStage(
          "authenticate",
        );

        setMessage(
          "Issuance session cancelled.",
        );
      } catch (value) {
        setError(
          formatError(
            value,
          ),
        );
      } finally {
        setBusy(false);
      }
    };

  const resetForAnother =
    () => {
      setStage(
        "authenticate",
      );

      setPending(
        null,
      );

      setSubject("");

      setAuthCode("");

      clearFeedback();
    };

  return (
    <article className="issuance-card">
      <div className="issuance-card-header">
        <div
          className="issuance-icon"
          aria-hidden="true"
        >
          {kind === "education"
            ? "ED"
            : "EI"}
        </div>

        <div className="issuance-card-heading">
          <span className="issuance-card-kicker">
            {kind === "education"
              ? "UNIVERSITY ISSUER"
              : "EMPLOYER ISSUER"}
          </span>

          <h3>
            {title}
          </h3>

          <p>
            {description}
          </p>
        </div>
      </div>

      <div className="issuance-stage-list">
        <Stage
          number={1}
          title="Authenticate"
          description="Authenticate with the issuer."
          state={
            getStageState(
              stage,
              "authenticate",
            )
          }
        />

        <Stage
          number={2}
          title="Issuance Session"
          description="Prepare the blind issuance session."
          state={
            getStageState(
              stage,
              "session_ready",
            )
          }
        />

        <Stage
          number={3}
          title="Issue Credential"
          description="Complete the issuer's credential flow."
          state={
            getStageState(
              stage,
              "issuing",
            )
          }
        />

        <Stage
          number={4}
          title="Credential Stored"
          description="Store the finalized credential locally."
          state={
            getStageState(
              stage,
              "stored",
            )
          }
        />
      </div>

      {stage === "stored" ? (
        <div className="issuance-complete">
          <div
            className="issuance-complete-icon"
            aria-hidden="true"
          >
            ✓
          </div>

          <div>
            <strong>
              Credential stored successfully
            </strong>

            <p>
              The finalized credential is now
              available in your encrypted local
              wallet.
            </p>
          </div>

          <button
            type="button"
            className="secondary-button"
            onClick={
              resetForAnother
            }
          >
            Issue Another
          </button>
        </div>
      ) : !pending ? (
        <div className="issuance-form">
          <div className="issuance-form-intro">
            <strong>
              Authenticate with the issuer
            </strong>

            <p>
              Provide only the local subject
              reference and demo authentication
              code. Credential claims are controlled
              by the issuer.
            </p>
          </div>

          <label className="form-label">
            Local subject reference

            <input
              type="text"
              value={
                subject
              }
              onChange={
                (
                  event,
                ) => {
                  setSubject(
                    event
                      .target
                      .value,
                  );
                }
              }
              placeholder={
                subjectPlaceholder
              }
              autoComplete="off"
              disabled={
                busy
              }
            />

            <span className="field-help">
              Local reference used by the issuer's
              demo authentication flow.
            </span>
          </label>

          <label className="form-label">
            Demo authentication code

            <input
              type="password"
              value={
                authCode
              }
              onChange={
                (
                  event,
                ) => {
                  setAuthCode(
                    event
                      .target
                      .value,
                  );
                }
              }
              placeholder="Enter authentication code"
              autoComplete="off"
              disabled={
                busy
              }
              onKeyDown={
                (
                  event,
                ) => {
                  if (
                    event.key
                    === "Enter"
                  ) {
                    void begin();
                  }
                }
              }
            />

            <span className="field-help">
              Used only for the issuer
              authentication request.
            </span>
          </label>

          <button
            type="button"
            className="primary-button full"
            disabled={
              busy
              || !subject.trim()
              || !authCode.trim()
            }
            onClick={
              () => {
                void begin();
              }
            }
          >
            {busy
              ? "Authenticating..."
              : "Authenticate & Start Issuance"}
          </button>
        </div>
      ) : (
        <div className="issuance-pending">
          <div className="pending-header">
            <div>
              <span className="pending-kicker">
                ISSUANCE SESSION
              </span>

              <strong>
                Ready to issue credential
              </strong>
            </div>

            <span className="status-badge info">
              <span className="status-dot" />
              READY
            </span>
          </div>

          <div className="pending-details">
            <div>
              <span>
                Credential Profile
              </span>

              <strong className="mono">
                {
                  pending
                    .credential_profile
                }
              </strong>
            </div>

            <div>
              <span>
                Issuer DID
              </span>

              <strong className="mono">
                {
                  pending
                    .issuer_did
                }
              </strong>
            </div>

            <div>
              <span>
                Definition Digest
              </span>

              <strong className="mono">
                {
                  pending
                    .issuer_definition_digest
                }
              </strong>
            </div>

            <div>
              <span>
                Session Expires
              </span>

              <strong>
                {
                  formatUnixTime(
                    pending
                      .session_expires_at,
                  )
                }
              </strong>
            </div>
          </div>

          <section className="issuance-explanation">
            <div className="issuance-explanation-heading">
              <span
                className="issuance-explanation-icon"
                aria-hidden="true"
              >
                <Icon name="lock" size={16} />
              </span>

              <strong>
                Privacy-preserving issuance
              </strong>
            </div>

            <div className="issuance-privacy-points">
              <div>
                <span>
                  1
                </span>

                <p>
                  The issuer controls the credential
                  claims.
                </p>
              </div>

              <div>
                <span>
                  2
                </span>

                <p>
                  The wallet contributes its hidden
                  holder binding through blind
                  issuance.
                </p>
              </div>

              <div>
                <span>
                  3
                </span>

                <p>
                  The hidden holder binding is not
                  revealed to the issuer.
                </p>
              </div>
            </div>
          </section>

          <div className="button-row">
            <button
              type="button"
              className="primary-button"
              disabled={
                busy
              }
              onClick={
                () => {
                  void complete();
                }
              }
            >
              {busy
                ? "Issuing Credential..."
                : "Issue Credential"}
            </button>

            <button
              type="button"
              className="secondary-button"
              disabled={
                busy
              }
              onClick={
                () => {
                  void cancel();
                }
              }
            >
              Cancel Session
            </button>
          </div>
        </div>
      )}

      {message && (
        <div
          className="success-box"
          role="status"
        >
          {message}
        </div>
      )}

      {error && (
        <div
          className="error-box"
          role="alert"
        >
          {error}
        </div>
      )}
    </article>
  );
}

export default function IssueCredential({
  universityUrl,
  employerUrl,
  onChanged,
}: IssueCredentialProps) {
  return (
    <div className="page">
      <section className="page-header">
        <span className="section-kicker">
          CREDENTIAL ISSUANCE
        </span>

        <h2>
          Obtain a Credential
        </h2>

        <p>
          Credentials are issued by trusted issuer
          services and stored securely inside your
          wallet.
        </p>
      </section>

      <section className="issuer-authority-notice">
        <div
          className="notice-icon"
          aria-hidden="true"
        >
          <Icon name="info" size={20} />
        </div>

        <div>
          <strong>
            Credential claims are
            issuer-authoritative
          </strong>

          <p>
            This wallet does not let you edit salary,
            education level, degree, dates or other
            credential claims. Those claims come from
            the issuer.
          </p>
        </div>
      </section>

      <section className="issuance-privacy-banner">
        <div
          className="issuance-privacy-banner-icon"
          aria-hidden="true"
        >
          <Icon name="key" size={20} />
        </div>

        <div>
          <strong>
            Blind issuance protects the holder
            binding
          </strong>

          <p>
            The wallet participates in issuance
            without revealing its hidden holder
            binding to the issuer.
          </p>
        </div>
      </section>

      <div className="issuance-grid">
        <IssuanceCard
          title="Education Credential"
          description="Obtain an EducationCredentialV1 from the university issuer."
          kind="education"
          issuerUrl={
            universityUrl
          }
          subjectPlaceholder="uni-001"
          onChanged={
            onChanged
          }
        />

        <IssuanceCard
          title="Employment Credential"
          description="Obtain an EmploymentIncomeCredentialV1 from the employer issuer."
          kind="employment"
          issuerUrl={
            employerUrl
          }
          subjectPlaceholder="emp-A17"
          onChanged={
            onChanged
          }
        />
      </div>
    </div>
  );
}