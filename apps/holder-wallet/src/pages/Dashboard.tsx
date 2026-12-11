import type {
  CredentialSummary,
  WalletStatus,
} from "../types";
import StatusBadge from "../components/StatusBadge";
import Icon, {
  type IconName,
} from "../components/Icon";

type Page =
  | "dashboard"
  | "credentials"
  | "issue"
  | "verify"
  | "settings";

type DashboardProps = {
  status: WalletStatus;
  credentials: CredentialSummary[];
  onNavigate: (page: Page) => void;
};

type StatCardProps = {
  icon: IconName;
  tone: "blue" | "green" | "amber";
  label: string;
  value: string | number;
  badge?: {
    label: string;
    tone: "success" | "warning" | "info";
  };
};

function StatCard({
  icon,
  tone,
  label,
  value,
  badge,
}: StatCardProps) {
  return (
    <article className="stat-card">
      <div className="stat-card-top">
        <div className={`stat-card-icon ${tone}`}>
          <Icon name={icon} size={20} />
        </div>

        {badge && (
          <StatusBadge
            label={badge.label}
            tone={badge.tone}
          />
        )}
      </div>

      <span className="stat-card-label">
        {label}
      </span>

      <strong className="stat-card-value">
        {value}
      </strong>
    </article>
  );
}

type ActionCardProps = {
  icon: IconName;
  title: string;
  description: string;
  primary?: boolean;
  onClick: () => void;
};

function ActionCard({
  icon,
  title,
  description,
  primary,
  onClick,
}: ActionCardProps) {
  return (
    <button
      type="button"
      className={
        primary
          ? "action-card primary-action"
          : "action-card"
      }
      onClick={onClick}
    >
      <span className="action-icon">
        <Icon name={icon} size={20} />
      </span>

      <span className="action-copy">
        <strong>{title}</strong>
        <small>{description}</small>
      </span>

      <span className="action-arrow">
        <Icon name="arrow-right" size={18} />
      </span>
    </button>
  );
}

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

  const readyCount =
    Number(hasEducation) +
    Number(hasEmployment);

  return (
    <div className="page">
      <section className="dashboard-hero">
        <div className="dashboard-hero-copy">
          <span className="hero-kicker">
            <Icon name="wallet" size={14} />
            HOLDER WALLET
          </span>

          <h2>Welcome back</h2>

          <p>
            Your credentials stay inside the
            local wallet while verification
            uses privacy-preserving proofs.
          </p>
        </div>

        <div className="dashboard-hero-status">
          <span className="hero-status-pill">
            <span className="hero-status-dot" />
            {status.unlocked
              ? "Wallet unlocked"
              : "Wallet locked"}
          </span>

          <div className="hero-progress">
            <div className="hero-progress-label">
              <span>Verification readiness</span>
              <strong>{readyCount} / 2</strong>
            </div>

            <div className="hero-progress-track">
              <div
                className="hero-progress-fill"
                style={{
                  width: `${(readyCount / 2) * 100}%`,
                }}
              />
            </div>
          </div>
        </div>
      </section>

      <section className="dashboard-grid">
        <StatCard
          icon="credentials"
          tone="blue"
          label="Stored credentials"
          value={credentials.length}
        />

        <StatCard
          icon="education"
          tone={hasEducation ? "green" : "amber"}
          label="Education credential"
          value={
            hasEducation
              ? "Available"
              : "Not available"
          }
          badge={{
            label: hasEducation
              ? "Available"
              : "Missing",
            tone: hasEducation
              ? "success"
              : "warning",
          }}
        />

        <StatCard
          icon="briefcase"
          tone={hasEmployment ? "green" : "amber"}
          label="Employment credential"
          value={
            hasEmployment
              ? "Available"
              : "Not available"
          }
          badge={{
            label: hasEmployment
              ? "Available"
              : "Missing",
            tone: hasEmployment
              ? "success"
              : "warning",
          }}
        />

        <StatCard
          icon="shield"
          tone={
            verificationReady
              ? "green"
              : "amber"
          }
          label="Private verification"
          value={
            verificationReady
              ? "Ready"
              : "Needs credentials"
          }
          badge={{
            label: verificationReady
              ? "Ready"
              : "Missing",
            tone: verificationReady
              ? "success"
              : "warning",
          }}
        />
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
          <ActionCard
            icon="credentials"
            title="View Credentials"
            description="Browse your safely stored credential metadata."
            onClick={() =>
              onNavigate("credentials")
            }
          />

          <ActionCard
            icon="plus"
            title="Obtain Credential"
            description="Start an issuance flow with a trusted issuer."
            onClick={() =>
              onNavigate("issue")
            }
          />

          <ActionCard
            icon="shield"
            title="Verify Identity"
            description="Inspect a request and create a privacy-preserving proof."
            primary
            onClick={() =>
              onNavigate("verify")
            }
          />
        </div>
      </section>

      <section className="privacy-notice">
        <div className="privacy-notice-icon">
          <Icon name="lock" size={20} />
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
