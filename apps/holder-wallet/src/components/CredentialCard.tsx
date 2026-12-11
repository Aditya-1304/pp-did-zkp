import type { CredentialSummary } from "../types";
import StatusBadge from "./StatusBadge";
import Icon from "./Icon";

type CredentialCardProps = {
  credential: CredentialSummary;
};

function getCredentialInfo(profile: string): {
  title: string;
  issuerLabel: string;
  shortLabel: string;
} {
  if (profile === "EducationCredentialV1") {
    return {
      title: "Education Credential",
      issuerLabel: "University Issuer",
      shortLabel: "ED",
    };
  }

  if (profile === "EmploymentIncomeCredentialV1") {
    return {
      title: "Employment & Income Credential",
      issuerLabel: "Employer Issuer",
      shortLabel: "EI",
    };
  }

  return {
    title: profile,
    issuerLabel: "Credential Issuer",
    shortLabel: "CR",
  };
}

function truncate(value: string, length: number): string {
  if (value.length <= length) {
    return value;
  }

  return `${value.slice(0, length)}...`;
}

export default function CredentialCard({
  credential,
}: CredentialCardProps) {
  const info = getCredentialInfo(
    credential.credential_profile,
  );

  return (
    <article className="credential-card">
      <div className="credential-card-header">
        <div
          className="credential-icon"
          aria-hidden="true"
        >
          <Icon
            name={
              info.shortLabel === "ED"
                ? "education"
                : info.shortLabel === "EI"
                  ? "briefcase"
                  : "credentials"
            }
            size={22}
          />
        </div>

        <div className="credential-heading">
          <span className="credential-profile-label">
            {info.issuerLabel}
          </span>

          <h3>{info.title}</h3>

          <p className="credential-profile-name">
            {credential.credential_profile}
          </p>
        </div>

        <StatusBadge
          label="Stored securely"
          tone="success"
        />
      </div>

      <div className="credential-divider" />

      <dl className="credential-details">
        <div className="credential-detail">
          <dt>Issuer</dt>

          <dd>
            {info.issuerLabel}
          </dd>
        </div>

        <div className="credential-detail">
          <dt>Issuer DID</dt>

          <dd className="mono">
            {credential.issuer_did}
          </dd>
        </div>

        <div className="credential-detail">
          <dt>Credential Profile</dt>

          <dd className="mono">
            {credential.credential_profile}
          </dd>
        </div>

        <div className="credential-detail">
          <dt>Profile Version</dt>

          <dd>
            v{credential.credential_profile_version}
          </dd>
        </div>

        <div className="credential-detail">
          <dt>Definition Digest</dt>

          <dd className="mono">
            {truncate(
              credential.issuer_definition_digest,
              32,
            )}
          </dd>
        </div>

        <div className="credential-detail">
          <dt>Storage Status</dt>

          <dd>
            <span className="credential-storage-status">
              <span
                className="credential-storage-dot"
                aria-hidden="true"
              />

              Encrypted local wallet
            </span>
          </dd>
        </div>
      </dl>

      <details className="technical-details">
        <summary>
          Technical Details
        </summary>

        <div className="technical-details-content">
          <div>
            <span>Record ID</span>

            <code>
              {credential.record_id}
            </code>
          </div>

          <div>
            <span>Credential Profile</span>

            <code>
              {credential.credential_profile}
            </code>
          </div>

          <div>
            <span>Profile Version</span>

            <code>
              {credential.credential_profile_version}
            </code>
          </div>

          <div>
            <span>Issuer DID</span>

            <code>
              {credential.issuer_did}
            </code>
          </div>

          <div>
            <span>Credential Definition Digest</span>

            <code>
              {credential.issuer_definition_digest}
            </code>
          </div>
        </div>
      </details>

      <div className="credential-privacy-note">
        <span
          className="credential-privacy-icon"
          aria-hidden="true"
        >
          ✓
        </span>

        <p>
          Sensitive credential claims are not
          displayed in the wallet interface.
        </p>
      </div>
    </article>
  );
}