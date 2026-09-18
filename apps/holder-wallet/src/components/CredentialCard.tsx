import type { CredentialSummary } from "../types";
import StatusBadge from "./StatusBadge";

type CredentialCardProps = {
  credential: CredentialSummary;
};

function friendlyProfile(profile: string): string {
  if (profile === "EducationCredentialV1") {
    return "Education Credential";
  }

  if (
    profile ===
    "EmploymentIncomeCredentialV1"
  ) {
    return "Employment & Income Credential";
  }

  return profile;
}

function truncate(
  value: string,
  length: number,
): string {
  if (value.length <= length) {
    return value;
  }

  return `${value.slice(0, length)}...`;
}

export default function CredentialCard({
  credential,
}: CredentialCardProps) {
  return (
    <article className="credential-card">
      <div className="credential-card-header">
        <div className="credential-icon">
          {credential.credential_profile ===
          "EducationCredentialV1"
            ? "ED"
            : "EI"}
        </div>

        <div className="credential-heading">
          <span className="credential-profile-label">
            {friendlyProfile(
              credential.credential_profile,
            )}
          </span>

          <h3>
            {credential.credential_profile}
          </h3>
        </div>

        <StatusBadge
          label="Stored securely"
          tone="success"
        />
      </div>

      <div className="credential-divider" />

      <dl className="credential-details">
        <div className="credential-detail">
          <dt>Issuer DID</dt>
          <dd className="mono">
            {credential.issuer_did}
          </dd>
        </div>

        <div className="credential-detail">
          <dt>Profile Version</dt>
          <dd>
            v{credential.credential_profile_version}
          </dd>
        </div>

        <div className="credential-detail">
          <dt>Credential Definition</dt>
          <dd className="mono">
            {truncate(
              credential.issuer_definition_digest,
              32,
            )}
          </dd>
        </div>

        <div className="credential-detail">
          <dt>Storage</dt>
          <dd>
            Encrypted local wallet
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
            <span>Definition Digest</span>
            <code>
              {credential.issuer_definition_digest}
            </code>
          </div>
        </div>
      </details>
    </article>
  );
}