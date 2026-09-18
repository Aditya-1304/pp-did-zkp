import type {
  IssuerVerificationResult,
  VerificationResult as VerificationResultData,
} from "../types";

import StatusBadge from "./StatusBadge";

type VerificationResultProps = {
  result: VerificationResultData;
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
        <span
          className="check-symbol"
          aria-hidden="true"
        >
          {value ? "✓" : "×"}
        </span>

        {value ? "PASS" : "FAIL"}
      </span>
    </div>
  );
}

function IssuerResultCard({
  issuer,
}: {
  issuer: IssuerVerificationResult;
}) {
  const trusted =
    issuer.did_resolved &&
    issuer.credential_definition_authenticated &&
    issuer.trusted_for_profile;

  return (
    <article className="issuer-result-card">
      <div className="issuer-result-header">
        <div>
          <span className="issuer-result-kicker">
            ISSUER
          </span>

          <h4>{issuer.role}</h4>
        </div>

        <StatusBadge
          label={
            trusted
              ? "TRUSTED"
              : "NOT TRUSTED"
          }
          tone={
            trusted
              ? "success"
              : "danger"
          }
        />
      </div>

      <div className="issuer-checks">
        <CheckRow
          label="DID resolved"
          value={
            issuer.did_resolved
          }
        />

        <CheckRow
          label="Credential definition authenticated"
          value={
            issuer.credential_definition_authenticated
          }
        />

        <CheckRow
          label="Trusted for profile"
          value={
            issuer.trusted_for_profile
          }
        />
      </div>
    </article>
  );
}

function RevocationStatus({
  status,
}: {
  status: VerificationResultData["revocation_status"];
}) {
  const checked =
    status === "NON_REVOKED";

  return (
    <div className="revocation-result">
      <div>
        <span className="result-meta-label">
          Revocation Status
        </span>

        <strong>
          {status}
        </strong>
      </div>

      <StatusBadge
        label={
          checked
            ? "CHECKED"
            : "NOT CHECKED"
        }
        tone={
          checked
            ? "success"
            : "warning"
        }
      />
    </div>
  );
}

export default function VerificationResult({
  result,
  proofGenerationMs,
}: VerificationResultProps) {
  /*
   * IMPORTANT:
   *
   * The backend owns the final verification decision.
   *
   * React does not recalculate the policy,
   * cryptographic validity, holder binding,
   * credential validity or overall result.
   */
  const accepted = result.overall;

  const requestAccepted =
    result.request.authenticated &&
    result.request.fresh &&
    result.request.not_expired &&
    result.request.not_previously_consumed;

  return (
    <section
      className={
        accepted
          ? "result-panel accepted"
          : "result-panel rejected"
      }
      aria-labelledby="verification-result-title"
    >
      {/* ---------- Result Header ---------- */}

      <div className="result-header">
        <div>
          <span className="section-kicker">
            VERIFICATION RESULT
          </span>

          <h2 id="verification-result-title">
            {accepted
              ? "Verification Accepted"
              : "Verification Rejected"}
          </h2>

          <p>
            This result was returned by the
            actual verifier flow. The wallet
            does not perform cryptographic
            verification in the browser.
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

      {/* ---------- Result Summary ---------- */}

      <div className="result-summary-grid">
        <div className="result-summary-item">
          <span>Overall Result</span>

          <strong>
            {accepted
              ? "ACCEPTED"
              : "REJECTED"}
          </strong>
        </div>

        <div className="result-summary-item">
          <span>Cryptographic Proof</span>

          <strong>
            {result.cryptographic_proof_valid
              ? "VALID"
              : "INVALID"}
          </strong>
        </div>

        <div className="result-summary-item">
          <span>Policy</span>

          <strong>
            {result.policy_satisfied
              ? "SATISFIED"
              : "NOT SATISFIED"}
          </strong>
        </div>

        <div className="result-summary-item">
          <span>Result Version</span>

          <strong className="mono">
            {result.version}
          </strong>
        </div>

        {proofGenerationMs !==
          undefined && (
          <div className="result-summary-item">
            <span>
              Proof Generation Time
            </span>

            <strong>
              {proofGenerationMs} ms
            </strong>
          </div>
        )}
      </div>

      {/* ---------- Request Checks ---------- */}

      <div className="result-section">
        <div className="result-section-heading">
          <div>
            <span className="section-kicker">
              REQUEST
            </span>

            <h3>
              Request Security Checks
            </h3>
          </div>

          <StatusBadge
            label={
              requestAccepted
                ? "REQUEST VALID"
                : "REQUEST INVALID"
            }
            tone={
              requestAccepted
                ? "success"
                : "danger"
            }
          />
        </div>

        <div className="check-grid">
          <CheckRow
            label="Request authenticated"
            value={
              result.request.authenticated
            }
          />

          <CheckRow
            label="Request fresh"
            value={
              result.request.fresh
            }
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

      {/* ---------- Proof / Policy Checks ---------- */}

      <div className="result-section">
        <div className="result-section-heading">
          <div>
            <span className="section-kicker">
              PROOF
            </span>

            <h3>
              Privacy-Preserving Verification
            </h3>
          </div>
        </div>

        <div className="check-grid">
          <CheckRow
            label="Cryptographic proof"
            value={
              result.cryptographic_proof_valid
            }
          />

          <CheckRow
            label="Policy satisfied"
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

      {/* ---------- Issuer Trust ---------- */}

      <div className="result-section">
        <div className="result-section-heading">
          <div>
            <span className="section-kicker">
              TRUST
            </span>

            <h3>
              Credential Issuer Trust
            </h3>

            <p className="result-section-description">
              The verifier separately checked
              issuer identity, credential-definition
              authenticity and profile trust.
            </p>
          </div>
        </div>

        <div className="issuer-results">
          {result.issuers.map(
            (issuer) => (
              <IssuerResultCard
                key={`${issuer.role}-${issuer.did_resolved}-${issuer.credential_definition_authenticated}`}
                issuer={issuer}
              />
            ),
          )}
        </div>
      </div>

      {/* ---------- Revocation ---------- */}

      <div className="result-section">
        <div className="result-section-heading">
          <div>
            <span className="section-kicker">
              REVOCATION
            </span>

            <h3>
              Revocation Status
            </h3>

            <p className="result-section-description">
              Revocation is not part of the
              normal B5 verification path unless
              the B7 non-revocation flow is
              explicitly used.
            </p>
          </div>
        </div>

        <RevocationStatus
          status={
            result.revocation_status
          }
        />
      </div>

      {/* ---------- Reason Codes ---------- */}

      {result.reason_codes.length >
        0 && (
        <div className="result-section">
          <div className="result-section-heading">
            <div>
              <span className="section-kicker">
                DIAGNOSTICS
              </span>

              <h3>
                Reason Codes
              </h3>
            </div>
          </div>

          <div className="reason-code-list">
            {result.reason_codes.map(
              (code) => (
                <code
                  key={code}
                  className="reason-code"
                >
                  {code}
                </code>
              ),
            )}
          </div>
        </div>
      )}

      {/* ---------- Privacy Note ---------- */}

      <div className="result-privacy-note">
        <strong>
          Privacy preserved
        </strong>

        <p>
          The verifier receives the verification
          result and proof outcome, not the
          holder's exact income, exact education
          level, complete credentials, holder-link
          secret or revocation identifier.
        </p>
      </div>
    </section>
  );
}