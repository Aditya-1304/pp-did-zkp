import {
  Building2,
  ChevronDown,
  Fingerprint,
  GraduationCap,
} from "lucide-react";

import PageShell from "../components/PageShell";
import StatusBadge from "../components/StatusBadge";

export default function UniversityIssuer() {
  return (
    <PageShell
      eyebrow="ISSUER"
      title="University Credential Issuer"
      description="Information about the service responsible for issuing EducationCredentialV1 credentials."
    >
      <section className="issuer-hero-card">
        <div className="issuer-hero-icon">
          <GraduationCap size={28} />
        </div>

        <div className="issuer-hero-content">
          <div className="issuer-hero-top">
            <span className="eyebrow">
              EDUCATION
            </span>

            <StatusBadge
              label="SERVICE STATUS"
              tone="info"
            />
          </div>

          <h2>
            University Credential Issuer
          </h2>

          <p>
            This issuer provides authenticated
            education credentials for the
            PP-DID-ZKP verification flow.
          </p>
        </div>
      </section>

      <section className="issuer-info-grid">
        <InfoCard
          icon={<Building2 size={19} />}
          label="Credential Profile"
          value="EducationCredentialV1"
        />

        <InfoCard
          icon={<Fingerprint size={19} />}
          label="Issuer DID"
          value="Loaded from issuer service"
          muted
        />

        <InfoCard
          icon={<Building2 size={19} />}
          label="Credential Definition"
          value="Loaded from issuer service"
          muted
        />
      </section>

      <section className="technical-section">
        <details className="technical-details">
          <summary>
            <span>
              Technical Details
            </span>

            <ChevronDown size={17} />
          </summary>

          <div className="technical-content">
            <p>
              The live implementation will
              populate these fields from the
              issuer's public endpoints.
            </p>

            <div className="json-placeholder">
              <span>
                DID document
              </span>

              <code>
                GET /.well-known/did.json
              </code>
            </div>

            <div className="json-placeholder">
              <span>
                Credential definition
              </span>

              <code>
                GET /v1/credential-definition
              </code>
            </div>
          </div>
        </details>
      </section>
    </PageShell>
  );
}

function InfoCard({
  icon,
  label,
  value,
  muted = false,
}: {
  icon: React.ReactNode;
  label: string;
  value: string;
  muted?: boolean;
}) {
  return (
    <article className="issuer-info-card">
      <div className="issuer-info-icon">
        {icon}
      </div>

      <span>{label}</span>

      <strong
        className={muted ? "muted-value" : ""}
      >
        {value}
      </strong>
    </article>
  );
}