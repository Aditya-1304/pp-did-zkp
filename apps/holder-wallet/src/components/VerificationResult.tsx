import type {
  VerificationResult,
} from "../types";
import StatusBadge from "./StatusBadge";

type VerificationResultProps = {
  result: VerificationResult;
  proofGenerationMs?: number;
};

function CheckRow({
  label,
  value,
}: {
  label: string;
  value: boolean;
}) {
  return (
    <div className="check-row">
      <span>{label}</span>

      <span
        className={
          value
            ? "check-value success"
            : "check-value danger"
        }
      >
        <span className="check-symbol">
          {value ? "✓" : "×"}
        </span>

        {value ? "PASS" : "FAIL"}
      </span>
    </div>
  );
}

function IssuerRow({
  role,
  didResolved,
  definitionAuthenticated,
  trusted,
}: {
  role: string;
  didResolved: boolean;
  definitionAuthenticated: boolean;
  trusted: boolean;
}) {
  return (
    <article className="issuer-result-card">
      <div className="issuer-result-header">
        <h4>{role}</h4>

        <StatusBadge
          label={
            didResolved &&
            definitionAuthenticated &&
            trusted
              ? "Trusted"
              : "Not trusted"
          }
          tone={
            didResolved &&
            definitionAuthenticated &&
            trusted
              ? "success"
              : "danger"
          }
        />
      </div>

      <div className="issuer-checks">
        <CheckRow
          label="DID resolved"
          value={didResolved}
        />

        <CheckRow
          label="Credential definition authenticated"
          value={
            definitionAuthenticated
          }
        />

        <CheckRow
          label="Trusted for profile"
          value={trusted}
        />
      </div>
    </article>
  );
}

export default function VerificationResult({
  result,
  proofGenerationMs,
}: VerificationResultProps) {
  const accepted = result.overall;

  return (
    <section
      className={
        accepted
          ? "result-panel accepted"
          : "result-panel rejected"
      }
    >
      <div className="result-header">
        <div>
          <span className="section-kicker">
            VERIFICATION RESULT
          </span>

          <h2>
            {accepted
              ? "Verification Accepted"
              : "Verification Rejected"}
          </h2>

          <p>
            The result below comes from the
            actual verification flow.
          </p>
        </div>

        <StatusBadge
          label={
            accepted
              ? "ACCEPTED"
              : "REJECTED"
          }
          tone={
            accepted
              ? "success"
              : "danger"
          }
        />
      </div>

      <div className="result-summary-grid">
        <div className="result-summary-card">
          <span>Cryptographic Proof</span>
          <strong>
            {result.cryptographic_proof_valid
              ? "Valid"
              : "Invalid"}
          </strong>
        </div>

        <div className="result-summary-card">
          <span>Policy</span>
          <strong>
            {result.policy_satisfied
              ? "Satisfied"
              : "Not satisfied"}
          </strong>
        </div>

        <div className="result-summary-card">
          <span>Revocation</span>
          <strong>
            {result.revocation_status}
          </strong>
        </div>

        {proofGenerationMs !==
          undefined && (
          <div className="result-summary-card">
            <span>
              Proof Generation
            </span>

            <strong>
              {proofGenerationMs} ms
            </strong>
          </div>
        )}
      </div>

      <div className="result-section">
        <h3>Request Checks</h3>

        <div className="check-grid">
          <CheckRow
            label="Request authenticated"
            value={result.request.authenticated}
          />

          <CheckRow
            label="Request fresh"
            value={result.request.fresh}
          />

          <CheckRow
            label="Request not expired"
            value={
              result.request.not_expired
            }
          />

          <CheckRow
            label="Request not replayed"
            value={
              result.request
                .not_previously_consumed
            }
          />
        </div>
      </div>

      <div className="result-section">
        <h3>Verification Checks</h3>

        <div className="check-grid">
          <CheckRow
            label="Cryptographic proof"
            value={
              result.cryptographic_proof_valid
            }
          />

          <CheckRow
            label="Policy"
            value={
              result.policy_satisfied
            }
          />

          <CheckRow
            label="Same hidden holder binding"
            value={
              result.holder_binding
                .same_hidden_binding
            }
          />

          <CheckRow
            label="Education requirement"
            value={
              result.predicates
                .minimum_education_level
            }
          />

          <CheckRow
            label="Income requirement"
            value={
              result.predicates
                .minimum_income
            }
          />

          <CheckRow
            label="Education currently valid"
            value={
              result.predicates
                .education_currently_valid
            }
          />

          <CheckRow
            label="Employment currently valid"
            value={
              result.predicates
                .employment_currently_valid
            }
          />
        </div>
      </div>

      <div className="result-section">
        <h3>Issuer Trust</h3>

        <div className="issuer-results">
          {result.issuers.map(
            (issuer) => (
              <IssuerRow
                key={issuer.role}
                role={issuer.role}
                didResolved={
                  issuer.did_resolved
                }
                definitionAuthenticated={
                  issuer.credential_definition_authenticated
                }
                trusted={
                  issuer.trusted_for_profile
                }
              />
            ),
          )}
        </div>
      </div>

      <div className="result-footer">
        <div>
          <span>Revocation status</span>
          <strong className="warning-text">
            {result.revocation_status}
          </strong>
        </div>

        {result.reason_codes.length >
          0 && (
          <div>
            <span>Reason codes</span>

            <strong className="mono">
              {result.reason_codes.join(
                ", ",
              )}
            </strong>
          </div>
        )}
      </div>
    </section>
  );
}