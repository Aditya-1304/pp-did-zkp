import type {
  CredentialSummary,
  WalletStatus,
} from "../types";
import StatusBadge from "../components/StatusBadge";

type DashboardProps = {
  status: WalletStatus;
  credentials: CredentialSummary[];
  onNavigate: (
    page:
      | "dashboard"
      | "credentials"
      | "issue"
      | "verify"
      | "settings",
  ) => void;
};

export default function Dashboard({
  status,
  credentials,
  onNavigate,
}: DashboardProps) {
  const hasEducation =
    credentials.some(
      (credential) =>
        credential.credential_profile ===
        "EducationCredentialV1",
    );

  const hasEmployment =
    credentials.some(
      (credential) =>
        credential.credential_profile ===
        "EmploymentIncomeCredentialV1",
    );

  const verificationReady =
    hasEducation && hasEmployment;

  return (
    <div className="page">
      <section className="page-hero">
        <div>
          <span className="section-kicker">
            HOLDER WALLET
          </span>

          <h2>Dashboard</h2>

          <p>
            Your credentials stay inside the
            local wallet while verification
            uses privacy-preserving proofs.
          </p>
        </div>

        <StatusBadge
          label="UNLOCKED"
          tone="success"
        />
      </section>

      <section className="dashboard-grid">
        <article className="stat-card wallet-stat">
          <div className="stat-card-icon">
            W
          </div>

          <div>
            <span>Wallet</span>
            <strong>UNLOCKED</strong>
          </div>

          <StatusBadge
            label="Active"
            tone="success"
          />
        </article>

        <article className="stat-card">
          <div className="stat-card-icon">
            C
          </div>

          <div>
            <span>Stored Credentials</span>
            <strong>
              {credentials.length}
            </strong>
          </div>
        </article>

        <article className="stat-card">
          <div className="stat-card-icon">
            E
          </div>

          <div>
            <span>Education Credential</span>
            <strong>
              {hasEducation
                ? "AVAILABLE"
                : "NOT AVAILABLE"}
            </strong>
          </div>

          <StatusBadge
            label={
              hasEducation
                ? "Available"
                : "Missing"
            }
            tone={
              hasEducation
                ? "success"
                : "warning"
            }
          />
        </article>

        <article className="stat-card">
          <div className="stat-card-icon">
            I
          </div>

          <div>
            <span>Employment Credential</span>
            <strong>
              {hasEmployment
                ? "AVAILABLE"
                : "NOT AVAILABLE"}
            </strong>
          </div>

          <StatusBadge
            label={
              hasEmployment
                ? "Available"
                : "Missing"
            }
            tone={
              hasEmployment
                ? "success"
                : "warning"
            }
          />
        </article>

        <article className="stat-card verification-stat">
          <div className="stat-card-icon">
            ZK
          </div>

          <div>
            <span>
              Private Verification
            </span>

            <strong>
              {verificationReady
                ? "READY"
                : "MISSING CREDENTIALS"}
            </strong>
          </div>

          <StatusBadge
            label={
              verificationReady
                ? "Ready"
                : "Missing"
            }
            tone={
              verificationReady
                ? "success"
                : "warning"
            }
          />
        </article>
      </section>

      <section className="dashboard-actions">
        <div className="section-title">
          <span className="section-kicker">
            QUICK ACTIONS
          </span>

          <h3>
            What would you like to do?
          </h3>
        </div>

        <div className="action-grid">
          <button
            type="button"
            className="action-card"
            onClick={() =>
              onNavigate("credentials")
            }
          >
            <span className="action-icon">
              C
            </span>

            <span>
              <strong>
                View Credentials
              </strong>

              <small>
                View your safely stored
                credential metadata.
              </small>
            </span>

            <span className="action-arrow">
              →
            </span>
          </button>

          <button
            type="button"
            className="action-card"
            onClick={() =>
              onNavigate("issue")
            }
          >
            <span className="action-icon">
              +
            </span>

            <span>
              <strong>
                Obtain Credential
              </strong>

              <small>
                Start a credential issuance
                flow with an issuer.
              </small>
            </span>

            <span className="action-arrow">
              →
            </span>
          </button>

          <button
            type="button"
            className="action-card primary-action"
            onClick={() =>
              onNavigate("verify")
            }
          >
            <span className="action-icon">
              ZK
            </span>

            <span>
              <strong>
                Verify Identity
              </strong>

              <small>
                Inspect a request and create
                a privacy-preserving proof.
              </small>
            </span>

            <span className="action-arrow">
              →
            </span>
          </button>
        </div>
      </section>

      <section className="privacy-notice">
        <div className="privacy-notice-icon">
          🔒
        </div>

        <div>
          <h3>
            Privacy by design
          </h3>

          <p>
            Sensitive credential material and
            zero-knowledge proof bytes remain
            inside the Rust wallet boundary.
            The React interface receives only
            safe summaries and verification
            results.
          </p>
        </div>
      </section>
    </div>
  );
}