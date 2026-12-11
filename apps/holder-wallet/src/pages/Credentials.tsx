import type { CredentialSummary } from "../types";
import CredentialCard from "../components/CredentialCard";
import Icon from "../components/Icon";

type Page =
  | "dashboard"
  | "credentials"
  | "issue"
  | "verify"
  | "settings";

type CredentialsProps = {
  credentials: CredentialSummary[];

  onNavigate: (
    page: Page,
  ) => void;
};

export default function Credentials({
  credentials,
  onNavigate,
}: CredentialsProps) {
  return (
    <div className="page">
      <section className="page-header-row">
        <div>
          <span className="section-kicker">
            HOLDER WALLET
          </span>

          <h2>Credentials</h2>

          <p>
            Your credentials are stored in the
            local wallet. Only safe credential
            metadata is displayed here.
          </p>
        </div>

        <button
          type="button"
          className="primary-button"
          onClick={() => {
            onNavigate("issue");
          }}
        >
          Obtain Credential
        </button>
      </section>

      <section className="credential-privacy-banner">
        <div
          className="credential-privacy-banner-icon"
          aria-hidden="true"
        >
          <Icon name="lock" size={20} />
        </div>

        <div>
          <strong>
            Privacy-preserving credential storage
          </strong>

          <p>
            The wallet keeps credential material
            protected locally. Sensitive claims
            such as exact income and education
            values are not displayed by the
            React interface.
          </p>
        </div>
      </section>

      {credentials.length === 0 ? (
        <section className="empty-state-card">
          <div
            className="empty-state-icon"
            aria-hidden="true"
          >
            <Icon name="credentials" size={28} />
          </div>

          <h3>
            No credentials stored
          </h3>

          <p>
            You can obtain an education or
            employment credential using the
            issuance flow.
          </p>

          <button
            type="button"
            className="primary-button"
            onClick={() => {
              onNavigate("issue");
            }}
          >
            Obtain Your First Credential
          </button>
        </section>
      ) : (
        <>
          <div className="credential-page-summary">
            <div className="credential-page-count">
              <strong>
                {credentials.length}
              </strong>{" "}
              credential
              {credentials.length === 1
                ? ""
                : "s"} stored
            </div>

            <div className="credential-page-hidden">
              <Icon name="eye-off" size={15} />
              Sensitive claims remain hidden
            </div>
          </div>

          <div className="credential-grid">
            {credentials.map(
              (credential) => (
                <CredentialCard
                  key={credential.record_id}
                  credential={credential}
                />
              ),
            )}
          </div>
        </>
      )}
    </div>
  );
}