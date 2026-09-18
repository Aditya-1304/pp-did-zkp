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
  defaultSubject: string;
  defaultAuth: string;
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

  return "The operation could not be completed.";
}

function getStageState(
  stage: IssuanceStage,
  target: IssuanceStage,
): "active" | "complete" | "pending" {
  const order: IssuanceStage[] = [
    "authenticate",
    "session_ready",
    "issuing",
    "stored",
  ];

  const currentIndex =
    order.indexOf(stage);

  const targetIndex =
    order.indexOf(target);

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
      <span>
        {state === "complete"
          ? "✓"
          : number}
      </span>

      <div>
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
  defaultSubject,
  defaultAuth,
  onChanged,
}: IssuanceCardProps) {
  const [subject, setSubject] =
    useState(defaultSubject);

  const [authCode, setAuthCode] =
    useState(defaultAuth);

  const [pending, setPending] =
    useState<StartIssuanceResponse | null>(
      null,
    );

  const [stage, setStage] =
    useState<IssuanceStage>(
      "authenticate",
    );

  const [busy, setBusy] =
    useState(false);

  const [message, setMessage] =
    useState<string | null>(null);

  const [error, setError] =
    useState<string | null>(null);

  const begin = async () => {
    if (!subject.trim()) {
      setError(
        "Enter a local subject reference.",
      );

      return;
    }

    if (!authCode.trim()) {
      setError(
        "Enter the demo authentication code.",
      );

      return;
    }

    setBusy(true);
    setError(null);
    setMessage(null);

    /*
     * Beginning the flow means we are
     * performing issuer authentication.
     */
    setStage("authenticate");

    try {
      const response =
        await startIssuance({
          kind,
          issuer_base_url: issuerUrl,
          local_subject_ref:
            subject.trim(),
          demo_auth_code:
            authCode,
        });

      /*
       * The backend successfully created
       * the issuance session.
       */
      setPending(response);
      setStage("session_ready");

      setMessage(
        "Issuer authenticated and issuance session created.",
      );
    } catch (value) {
      setStage("authenticate");

      setError(
        formatError(value),
      );
    } finally {
      setBusy(false);
    }
  };

  const complete = async () => {
    if (!pending) {
      return;
    }

    setBusy(true);
    setError(null);
    setMessage(null);

    /*
     * We have moved from an established
     * session into actual credential issuance.
     */
    setStage("issuing");

    try {
      await completeIssuance(
        pending.flow_id,
      );

      /*
       * Only mark the credential as stored
       * after the backend operation succeeds.
       */
      setStage("stored");
      setPending(null);

      setMessage(
        "Credential finalized and encrypted in the local wallet.",
      );

      await onChanged();
    } catch (value) {
      /*
       * The session may no longer be usable,
       * but the credential was NOT confirmed
       * as stored.
       */
      setError(
        formatError(value),
      );

      setStage("session_ready");
    } finally {
      setBusy(false);
    }
  };

  const cancel = async () => {
    if (!pending) {
      return;
    }

    setBusy(true);
    setError(null);

    try {
      await cancelIssuanceFlow(
        pending.flow_id,
      );

      setPending(null);
      setStage("authenticate");

      setMessage(
        "Issuance session cancelled.",
      );
    } catch (value) {
      setError(
        formatError(value),
      );
    } finally {
      setBusy(false);
    }
  };

  const resetStoredState =
    () => {
      setStage("authenticate");
      setMessage(null);
      setError(null);
    };

  return (
    <article className="issuance-card">
      <div className="issuance-card-header">
        <div className="issuance-icon">
          {kind === "education"
            ? "ED"
            : "EI"}
        </div>

        <div>
          <h3>{title}</h3>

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
          state={getStageState(
            stage,
            "authenticate",
          )}
        />

        <Stage
          number={2}
          title="Issuance Session"
          description="Prepare the blind issuance session."
          state={getStageState(
            stage,
            "session_ready",
          )}
        />

        <Stage
          number={3}
          title="Issue Credential"
          description="Complete the issuer's credential flow."
          state={getStageState(
            stage,
            "issuing",
          )}
        />

        <Stage
          number={4}
          title="Credential Stored"
          description="Store the finalized credential locally."
          state={getStageState(
            stage,
            "stored",
          )}
        />
      </div>

      {stage === "stored" ? (
        <div className="issuance-complete">
          <div className="issuance-complete-icon">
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
              resetStoredState
            }
          >
            Issue Another
          </button>
        </div>
      ) : !pending ? (
        <>
          <label className="form-label">
            Local subject reference

            <input
              value={subject}
              onChange={(event) =>
                setSubject(
                  event.target.value,
                )
              }
              placeholder="uni-001"
            />
          </label>

          <label className="form-label">
            Demo authentication code

            <input
              type="password"
              value={authCode}
              onChange={(event) =>
                setAuthCode(
                  event.target.value,
                )
              }
            />
          </label>

          <button
            type="button"
            className="primary-button full"
            disabled={busy}
            onClick={() =>
              void begin()
            }
          >
            {busy
              ? "Authenticating..."
              : "Start Issuance"}
          </button>
        </>
      ) : (
        <div className="issuance-pending">
          <div className="pending-header">
            <span>
              Issuance session ready
            </span>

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
                  pending.credential_profile
                }
              </strong>
            </div>

            <div>
              <span>
                Issuer DID
              </span>

              <strong className="mono">
                {pending.issuer_did}
              </strong>
            </div>

            <div>
              <span>
                Session Expires
              </span>

              <strong>
                {formatUnixTime(
                  pending.session_expires_at,
                )}
              </strong>
            </div>
          </div>

          <div className="issuance-explanation">
            <strong>
              Privacy-preserving issuance
            </strong>

            <p>
              The issuer controls the
              credential claims. The wallet
              contributes its hidden holder
              binding using blind issuance.
              The hidden holder binding is
              not revealed to the issuer.
            </p>
          </div>

          <div className="button-row">
            <button
              type="button"
              className="primary-button"
              disabled={busy}
              onClick={() =>
                void complete()
              }
            >
              {busy
                ? "Issuing..."
                : "Complete Issuance"}
            </button>

            <button
              type="button"
              className="secondary-button"
              disabled={busy}
              onClick={() =>
                void cancel()
              }
            >
              Cancel
            </button>
          </div>
        </div>
      )}

      {message && (
        <div className="success-box">
          {message}
        </div>
      )}

      {error && (
        <div className="error-box">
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
          Credentials are issued by trusted
          issuer services and stored securely
          inside your wallet.
        </p>
      </section>

      <section className="issuer-authority-notice">
        <div className="notice-icon">
          i
        </div>

        <div>
          <strong>
            Claims are issuer-authoritative
          </strong>

          <p>
            This wallet does not let you edit
            salary, education level, degree,
            dates, or other credential claims.
            Those claims come from the issuer.
          </p>
        </div>
      </section>

      <div className="issuance-grid">
        <IssuanceCard
          title="Education Credential"
          description="Obtain an EducationCredentialV1 from the university issuer."
          kind="education"
          issuerUrl={universityUrl}
          defaultSubject="uni-001"
          defaultAuth="university-demo-001"
          onChanged={onChanged}
        />

        <IssuanceCard
          title="Employment Credential"
          description="Obtain an EmploymentIncomeCredentialV1 from the employer issuer."
          kind="employment"
          issuerUrl={employerUrl}
          defaultSubject="emp-A17"
          defaultAuth="employer-demo-A17"
          onChanged={onChanged}
        />
      </div>
    </div>
  );
}