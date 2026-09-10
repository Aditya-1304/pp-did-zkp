import {
  useCallback,
  useEffect,
  useState,
} from "react";

import {
  approveAndCreatePresentation,
  cancelIssuanceFlow,
  cancelVerificationFlow,
  completeIssuance,
  createDemoVerificationRequest,
  createVault,
  inspectVerificationRequest,
  listCredentialSummaries,
  lockVault,
  startIssuance,
  touchWalletActivity,
  unlockVault,
  walletStatus,
} from "./api";

import type {
  ApproveVerificationResponse,
  CommandError,
  CredentialSummary,
  InspectVerificationResponse,
  IssuanceKind,
  StartIssuanceResponse,
  VerificationResult,
  WalletStatus,
} from "./types";

const DEFAULT_UNIVERSITY_URL =
  "http://127.0.0.1:8101";

const DEFAULT_EMPLOYER_URL =
  "http://127.0.0.1:8102";

const DEFAULT_VERIFIER_URL =
  "http://127.0.0.1:8200";

type Tab = "credentials" | "verification";

function App() {
  const [status, setStatus] =
    useState<WalletStatus | null>(null);

  const [credentials, setCredentials] =
    useState<CredentialSummary[]>([]);

  const [tab, setTab] =
    useState<Tab>("credentials");

  const [universityUrl, setUniversityUrl] =
    useState(DEFAULT_UNIVERSITY_URL);

  const [employerUrl, setEmployerUrl] =
    useState(DEFAULT_EMPLOYER_URL);

  const [verifierUrl, setVerifierUrl] =
    useState(DEFAULT_VERIFIER_URL);

  const refreshStatus = useCallback(async () => {
    try {
      const next = await walletStatus();

      setStatus(next);

      if (next.unlocked) {
        const summaries =
          await listCredentialSummaries();

        setCredentials(summaries);
      } else {
        setCredentials([]);
      }
    } catch (error) {
      console.error(error);
    }
  }, []);

  useEffect(() => {
    void refreshStatus();

    const timer = window.setInterval(
      () => {
        void refreshStatus();
      },
      5_000,
    );

    return () => {
      window.clearInterval(timer);
    };
  }, [refreshStatus]);

  useEffect(() => {
    let lastTouch = 0;

    const reportActivity = () => {
      const now = Date.now();

      if (now - lastTouch < 30_000) {
        return;
      }

      lastTouch = now;

      void touchWalletActivity().catch(() => {
        // Wallet may simply be locked.
      });
    };

    window.addEventListener(
      "pointerdown",
      reportActivity,
    );

    window.addEventListener(
      "keydown",
      reportActivity,
    );

    return () => {
      window.removeEventListener(
        "pointerdown",
        reportActivity,
      );

      window.removeEventListener(
        "keydown",
        reportActivity,
      );
    };
  }, []);

  const refreshCredentials =
    useCallback(async () => {
      const summaries =
        await listCredentialSummaries();

      setCredentials(summaries);
    }, []);

  const handleLock = async () => {
    await lockVault();

    setCredentials([]);

    await refreshStatus();
  };

  if (!status) {
    return (
      <main className="center-screen">
        <div className="loader" />
        <p>Opening wallet...</p>
      </main>
    );
  }

  if (!status.unlocked) {
    return (
      <LockedWallet
        exists={status.exists}
        onAuthenticated={refreshStatus}
      />
    );
  }

  return (
    <div className="app-shell">
      <header className="topbar">
        <div>
          <p className="eyebrow">
            PP-DID-ZKP
          </p>

          <h1>Holder Wallet</h1>
        </div>

        <div className="topbar-actions">
          <span className="status-pill success">
            Vault unlocked
          </span>

          <button
            className="secondary-button"
            onClick={() => void handleLock()}
          >
            Lock wallet
          </button>
        </div>
      </header>

      <ServiceConfiguration
        universityUrl={universityUrl}
        employerUrl={employerUrl}
        verifierUrl={verifierUrl}
        setUniversityUrl={setUniversityUrl}
        setEmployerUrl={setEmployerUrl}
        setVerifierUrl={setVerifierUrl}
      />

      <nav className="tabs">
        <button
          className={
            tab === "credentials"
              ? "tab active"
              : "tab"
          }
          onClick={() => setTab("credentials")}
        >
          Credentials
        </button>

        <button
          className={
            tab === "verification"
              ? "tab active"
              : "tab"
          }
          onClick={() => setTab("verification")}
        >
          Verification
        </button>
      </nav>

      <main className="content">
        {tab === "credentials" ? (
          <CredentialsView
            credentials={credentials}
            universityUrl={universityUrl}
            employerUrl={employerUrl}
            onChanged={refreshCredentials}
          />
        ) : (
          <VerificationView
            verifierUrl={verifierUrl}
            universityUrl={universityUrl}
            employerUrl={employerUrl}
          />
        )}
      </main>
    </div>
  );
}

type LockedWalletProps = {
  exists: boolean;
  onAuthenticated: () => Promise<void>;
};

function LockedWallet({
  exists,
  onAuthenticated,
}: LockedWalletProps) {
  const [password, setPassword] = useState("");

  const [confirmPassword, setConfirmPassword] =
    useState("");

  const [busy, setBusy] = useState(false);

  const [error, setError] =
    useState<string | null>(null);

  const submit = async () => {
    setError(null);

    if (!password) {
      setError("Enter a wallet password.");
      return;
    }

    if (!exists && password !== confirmPassword) {
      setError("Passwords do not match.");
      return;
    }

    setBusy(true);

    try {
      if (exists) {
        await unlockVault(password);
      } else {
        await createVault(password);
      }

      setPassword("");
      setConfirmPassword("");

      await onAuthenticated();
    } catch (value) {
      setError(formatError(value));
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="center-screen">
      <section className="auth-card">
        <p className="eyebrow">
          PP-DID-ZKP
        </p>

        <h1>
          {exists
            ? "Unlock holder wallet"
            : "Create holder wallet"}
        </h1>

        <p className="muted">
          Credential material and the hidden holder
          binding remain encrypted in the local Rust
          wallet.
        </p>

        <label>
          Wallet password

          <input
            type="password"
            autoComplete={
              exists
                ? "current-password"
                : "new-password"
            }
            value={password}
            onChange={(event) =>
              setPassword(event.target.value)
            }
          />
        </label>

        {!exists && (
          <label>
            Confirm password

            <input
              type="password"
              autoComplete="new-password"
              value={confirmPassword}
              onChange={(event) =>
                setConfirmPassword(
                  event.target.value,
                )
              }
            />
          </label>
        )}

        {error && (
          <div className="error-box">
            {error}
          </div>
        )}

        <button
          className="primary-button full"
          disabled={busy}
          onClick={() => void submit()}
        >
          {busy
            ? "Working..."
            : exists
              ? "Unlock"
              : "Create vault"}
        </button>
      </section>
    </main>
  );
}

type ServiceConfigurationProps = {
  universityUrl: string;
  employerUrl: string;
  verifierUrl: string;
  setUniversityUrl: (value: string) => void;
  setEmployerUrl: (value: string) => void;
  setVerifierUrl: (value: string) => void;
};

function ServiceConfiguration({
  universityUrl,
  employerUrl,
  verifierUrl,
  setUniversityUrl,
  setEmployerUrl,
  setVerifierUrl,
}: ServiceConfigurationProps) {
  return (
    <section className="service-config">
      <label>
        University issuer

        <input
          value={universityUrl}
          onChange={(event) =>
            setUniversityUrl(event.target.value)
          }
        />
      </label>

      <label>
        Employer issuer

        <input
          value={employerUrl}
          onChange={(event) =>
            setEmployerUrl(event.target.value)
          }
        />
      </label>

      <label>
        Verifier

        <input
          value={verifierUrl}
          onChange={(event) =>
            setVerifierUrl(event.target.value)
          }
        />
      </label>
    </section>
  );
}

type CredentialsViewProps = {
  credentials: CredentialSummary[];
  universityUrl: string;
  employerUrl: string;
  onChanged: () => Promise<void>;
};

function CredentialsView({
  credentials,
  universityUrl,
  employerUrl,
  onChanged,
}: CredentialsViewProps) {
  return (
    <>
      <section className="section-heading">
        <div>
          <h2>Credentials</h2>

          <p className="muted">
            Only display-safe metadata leaves the Rust
            wallet boundary.
          </p>
        </div>

        <span className="count">
          {credentials.length} stored
        </span>
      </section>

      <div className="credential-grid">
        {credentials.length === 0 && (
          <div className="empty-state">
            No credentials have been issued yet.
          </div>
        )}

        {credentials.map((credential) => (
          <CredentialCard
            key={credential.record_id}
            credential={credential}
          />
        ))}
      </div>

      <section className="section-heading spaced">
        <div>
          <h2>Obtain credentials</h2>

          <p className="muted">
            Issuer-controlled claims are loaded by the
            issuer service. The wallet supplies only its
            blind holder binding.
          </p>
        </div>
      </section>

      <div className="two-column">
        <IssuanceCard
          title="University credential"
          kind="education"
          issuerUrl={universityUrl}
          defaultSubject="uni-001"
          defaultAuth="university-demo-001"
          onChanged={onChanged}
        />

        <IssuanceCard
          title="Employment credential"
          kind="employment"
          issuerUrl={employerUrl}
          defaultSubject="emp-A17"
          defaultAuth="employer-demo-A17"
          onChanged={onChanged}
        />
      </div>
    </>
  );
}

function CredentialCard({
  credential,
}: {
  credential: CredentialSummary;
}) {
  return (
    <article className="credential-card">
      <span className="credential-type">
        {friendlyProfile(
          credential.credential_profile,
        )}
      </span>

      <h3>{credential.issuer_did}</h3>

      <dl>
        <div>
          <dt>Profile</dt>
          <dd>
            {credential.credential_profile}
          </dd>
        </div>

        <div>
          <dt>Version</dt>
          <dd>
            {credential.credential_profile_version}
          </dd>
        </div>

        <div>
          <dt>Definition</dt>
          <dd className="mono">
            {truncate(
              credential.issuer_definition_digest,
              28,
            )}
          </dd>
        </div>
      </dl>
    </article>
  );
}

type IssuanceCardProps = {
  title: string;
  kind: IssuanceKind;
  issuerUrl: string;
  defaultSubject: string;
  defaultAuth: string;
  onChanged: () => Promise<void>;
};

function IssuanceCard({
  title,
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

  const [busy, setBusy] = useState(false);

  const [message, setMessage] =
    useState<string | null>(null);

  const [error, setError] =
    useState<string | null>(null);

  const begin = async () => {
    setBusy(true);
    setError(null);
    setMessage(null);

    try {
      const result = await startIssuance({
        kind,
        issuer_base_url: issuerUrl,
        local_subject_ref: subject,
        demo_auth_code: authCode,
      });

      setPending(result);

      setMessage(
        "Issuer authenticated and blind issuance session created.",
      );
    } catch (value) {
      setError(formatError(value));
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

    try {
      await completeIssuance(
        pending.flow_id,
      );

      setPending(null);

      setMessage(
        "Credential finalized and encrypted in the local wallet.",
      );

      await onChanged();
    } catch (value) {
      setPending(null);
      setError(formatError(value));
    } finally {
      setBusy(false);
    }
  };

  const cancel = async () => {
    if (!pending) {
      return;
    }

    try {
      await cancelIssuanceFlow(
        pending.flow_id,
      );
    } finally {
      setPending(null);
      setMessage(null);
    }
  };

  return (
    <article className="panel">
      <h3>{title}</h3>

      <label>
        Local subject reference

        <input
          value={subject}
          onChange={(event) =>
            setSubject(event.target.value)
          }
        />
      </label>

      <label>
        Demo authentication code

        <input
          type="password"
          value={authCode}
          onChange={(event) =>
            setAuthCode(event.target.value)
          }
        />
      </label>

      {!pending ? (
        <button
          className="primary-button"
          disabled={busy}
          onClick={() => void begin()}
        >
          {busy
            ? "Starting..."
            : "Start issuance"}
        </button>
      ) : (
        <div className="pending-box">
          <p>
            <strong>
              {pending.credential_profile}
            </strong>
          </p>

          <p className="small mono">
            {pending.issuer_did}
          </p>

          <p className="small">
            Session expires{" "}
            {formatUnixTime(
              pending.session_expires_at,
            )}
          </p>

          <div className="button-row">
            <button
              className="primary-button"
              disabled={busy}
              onClick={() => void complete()}
            >
              {busy
                ? "Issuing..."
                : "Complete issuance"}
            </button>

            <button
              className="secondary-button"
              disabled={busy}
              onClick={() => void cancel()}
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

type VerificationViewProps = {
  verifierUrl: string;
  universityUrl: string;
  employerUrl: string;
};

function VerificationView({
  verifierUrl,
  universityUrl,
  employerUrl,
}: VerificationViewProps) {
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

  const [busyMessage, setBusyMessage] =
    useState<string | null>(null);

  const [error, setError] =
    useState<string | null>(null);

  const createRequest = async () => {
    const parsed = Number(threshold);

    if (
      !Number.isSafeInteger(parsed)
      || parsed < 0
    ) {
      setError(
        "Income threshold must be a non-negative safe integer.",
      );

      return;
    }

    setBusyMessage(
      "Creating signed verification request...",
    );

    setError(null);
    setInspection(null);
    setVerification(null);

    try {
      const result =
        await createDemoVerificationRequest({
          verifier_base_url: verifierUrl,
          minimum_annual_income_inr: parsed,
        });

      setRequestId(result.request_id);
    } catch (value) {
      setError(formatError(value));
    } finally {
      setBusyMessage(null);
    }
  };

  const inspect = async () => {
    if (!requestId.trim()) {
      setError("Enter a verification request ID.");
      return;
    }

    setBusyMessage(
      "Authenticating verifier request and issuer definitions...",
    );

    setError(null);
    setInspection(null);
    setVerification(null);

    try {
      const result =
        await inspectVerificationRequest({
          verifier_base_url: verifierUrl,
          request_id: requestId.trim(),
          university_base_url:
            universityUrl,
          employer_base_url:
            employerUrl,
        });

      setInspection(result);
    } catch (value) {
      setError(formatError(value));
    } finally {
      setBusyMessage(null);
    }
  };

  const decline = async () => {
    if (!inspection) {
      return;
    }

    try {
      await cancelVerificationFlow(
        inspection.flow_id,
      );
    } finally {
      setInspection(null);
    }
  };

  const approve = async () => {
    if (!inspection) {
      return;
    }

    setBusyMessage(
      "Generating compound zero-knowledge proof locally...",
    );

    setError(null);

    try {
      const result =
        await approveAndCreatePresentation(
          inspection.flow_id,
        );

      setVerification(result);
      setInspection(null);
    } catch (value) {
      setInspection(null);
      setError(formatError(value));
    } finally {
      setBusyMessage(null);
    }
  };

  return (
    <>
      <section className="section-heading">
        <div>
          <h2>Private verification</h2>

          <p className="muted">
            Authenticate a signed request, inspect
            exactly what will be proved, then create one
            compound presentation locally.
          </p>
        </div>
      </section>

      <div className="two-column">
        <article className="panel">
          <h3>Demo request</h3>

          <label>
            Minimum annual income in INR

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
            className="secondary-button"
            disabled={Boolean(busyMessage)}
            onClick={() =>
              void createRequest()
            }
          >
            Create signed demo request
          </button>

          <div className="separator" />

          <label>
            Request ID

            <input
              value={requestId}
              onChange={(event) =>
                setRequestId(
                  event.target.value,
                )
              }
              placeholder="Verifier request ID"
            />
          </label>

          <button
            className="primary-button"
            disabled={Boolean(busyMessage)}
            onClick={() => void inspect()}
          >
            Inspect request
          </button>
        </article>

        <article className="panel privacy-panel">
          <h3>Privacy boundary</h3>

          <p>
            Raw credentials never leave the encrypted
            wallet during this flow.
          </p>

          <p>
            Exact income, exact ISCED level and the
            holder link secret remain hidden.
          </p>

          <p>
            The presentation is sent from Rust directly
            to the verifier and is never exposed to
            JavaScript.
          </p>
        </article>
      </div>

      {busyMessage && (
        <div className="progress-panel">
          <div className="loader" />
          <strong>{busyMessage}</strong>
        </div>
      )}

      {error && (
        <div className="error-box spaced">
          {error}
        </div>
      )}

      {inspection && (
        <ConsentPanel
          inspection={inspection}
          onApprove={approve}
          onDecline={decline}
        />
      )}

      {verification && (
        <VerificationResultCard
          response={verification}
        />
      )}
    </>
  );
}

type ConsentPanelProps = {
  inspection: InspectVerificationResponse;
  onApprove: () => Promise<void>;
  onDecline: () => Promise<void>;
};

function ConsentPanel({
  inspection,
  onApprove,
  onDecline,
}: ConsentPanelProps) {
  const request = inspection.inspection;

  return (
    <section className="consent-panel">
      <div className="section-heading">
        <div>
          <p className="eyebrow">
            Authenticated request
          </p>

          <h2>User consent</h2>
        </div>

        <span className="status-pill success">
          Request authenticated
        </span>
      </div>

      <div className="request-grid">
        <Info
          label="Verifier"
          value={request.verifier_did}
        />

        <Info
          label="Audience"
          value={request.audience}
        />

        <Info
          label="Policy"
          value={`${request.policy_id} v${request.policy_version}`}
        />

        <Info
          label="Verification day"
          value={formatEpochDay(
            request.verification_day,
          )}
        />

        <Info
          label="Education requirement"
          value={`ISCED ${request.minimum_isced_level} to ${request.maximum_isced_level}`}
        />

        <Info
          label="Income requirement"
          value={`INR ${formatNumber(request.minimum_annual_income_inr)} or higher`}
        />
      </div>

      <div className="consent-columns">
        <DisclosureList
          title="Verifier will learn"
          values={request.will_reveal}
        />

        <DisclosureList
          title="Proved privately"
          values={
            request.will_prove_privately
          }
        />

        <DisclosureList
          title="Remains hidden"
          values={request.kept_hidden}
        />
      </div>

      <div className="button-row right">
        <button
          className="secondary-button"
          onClick={() => void onDecline()}
        >
          Decline
        </button>

        <button
          className="primary-button"
          onClick={() => void onApprove()}
        >
          Approve and generate proof
        </button>
      </div>
    </section>
  );
}

function DisclosureList({
  title,
  values,
}: {
  title: string;
  values: string[];
}) {
  return (
    <div className="disclosure-card">
      <h3>{title}</h3>

      <ul>
        {values.map((value) => (
          <li key={value}>
            {value}
          </li>
        ))}
      </ul>
    </div>
  );
}

function VerificationResultCard({
  response,
}: {
  response: ApproveVerificationResponse;
}) {
  const result = response.result;

  return (
    <section
      className={
        result.overall
          ? "result-panel accepted"
          : "result-panel rejected"
      }
    >
      <div className="section-heading">
        <div>
          <p className="eyebrow">
            Verification complete
          </p>

          <h2>
            {result.overall
              ? "Policy satisfied"
              : "Verification rejected"}
          </h2>
        </div>

        <span
          className={
            result.overall
              ? "status-pill success"
              : "status-pill danger"
          }
        >
          {result.overall
            ? "ACCEPTED"
            : "REJECTED"}
        </span>
      </div>

      <p>
        Local proof generation:{" "}
        <strong>
          {response.proof_generation_ms} ms
        </strong>
      </p>

      <div className="result-grid">
        <ResultFlag
          label="Cryptographic proof"
          value={
            result.cryptographic_proof_valid
          }
        />

        <ResultFlag
          label="Policy"
          value={result.policy_satisfied}
        />

        <ResultFlag
          label="Same hidden binding"
          value={
            result.holder_binding
              .same_hidden_binding
          }
        />

        <ResultFlag
          label="Education predicate"
          value={
            result.predicates
              .minimum_education_level
          }
        />

        <ResultFlag
          label="Income predicate"
          value={
            result.predicates.minimum_income
          }
        />

        <ResultFlag
          label="Education current"
          value={
            result.predicates
              .education_currently_valid
          }
        />

        <ResultFlag
          label="Employment current"
          value={
            result.predicates
              .employment_currently_valid
          }
        />
      </div>

      <div className="issuer-results">
        {result.issuers.map((issuer) => (
          <div
            className="issuer-result"
            key={issuer.role}
          >
            <strong>
              {issuer.role}
            </strong>

            <span>
              DID:{" "}
              {yesNo(
                issuer.did_resolved,
              )}
            </span>

            <span>
              Definition:{" "}
              {yesNo(
                issuer
                  .credential_definition_authenticated,
              )}
            </span>

            <span>
              Trusted:{" "}
              {yesNo(
                issuer.trusted_for_profile,
              )}
            </span>
          </div>
        ))}
      </div>

      <p className="small">
        Revocation status:{" "}
        <strong>
          {result.revocation_status}
        </strong>
      </p>

      {result.reason_codes.length > 0 && (
        <p className="small">
          Reason codes:{" "}
          {result.reason_codes.join(", ")}
        </p>
      )}
    </section>
  );
}

function ResultFlag({
  label,
  value,
}: {
  label: string;
  value: boolean;
}) {
  return (
    <div className="result-flag">
      <span>{label}</span>

      <strong
        className={
          value ? "good-text" : "bad-text"
        }
      >
        {yesNo(value)}
      </strong>
    </div>
  );
}

function Info({
  label,
  value,
}: {
  label: string;
  value: string;
}) {
  return (
    <div className="info">
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  );
}

function friendlyProfile(
  profile: string,
): string {
  if (profile === "EducationCredentialV1") {
    return "Education";
  }

  if (
    profile
    === "EmploymentIncomeCredentialV1"
  ) {
    return "Employment / Income";
  }

  return profile;
}

function truncate(
  value: string,
  size: number,
): string {
  if (value.length <= size) {
    return value;
  }

  return `${value.slice(0, size)}...`;
}

function formatNumber(
  value: number,
): string {
  return new Intl.NumberFormat(
    "en-IN",
  ).format(value);
}

function formatUnixTime(
  value: number,
): string {
  return new Date(
    value * 1_000,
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

function yesNo(
  value: boolean,
): string {
  return value ? "PASS" : "FAIL";
}

function formatError(
  value: unknown,
): string {
  if (
    typeof value === "object"
    && value !== null
  ) {
    const error =
      value as Partial<CommandError>;

    if (error.code && error.message) {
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

export default App;
