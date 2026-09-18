import type {
  CredentialSummary,
} from "../types";
import CredentialCard from "../components/CredentialCard";

type CredentialsProps = {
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
            Only display-safe credential metadata
            is shown here.
          </p>
        </div>

        <button
          type="button"
          className="primary-button"
          onClick={() =>
            onNavigate("issue")
          }
        >
          Obtain Credential
        </button>
      </section>

      {credentials.length === 0 ? (
        <section className="empty-state-card">
          <div className="empty-state-icon">
            C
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
            onClick={() =>
              onNavigate("issue")
            }
          >
            Obtain Your First Credential
          </button>
        </section>
      ) : (
        <>
          <div className="credential-page-summary">
            <span>
              {credentials.length} credential
              {credentials.length === 1
                ? ""
                : "s"} stored
            </span>

            <span>
              Sensitive claims remain hidden
            </span>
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