import {
  CheckCircle2,
  ShieldCheck,
  XCircle,
} from "lucide-react";

import type { ReactNode } from "react";

import type {
  VerificationResult as VerificationResultData,
} from "../types/verifier";

type VerificationResultProps = {
  result: VerificationResultData;
  proofGenerationMs?: number;
};

function CheckRow({
  label,
  passed,
}: {
  label: string;
  passed: boolean;
}) {
  return (
    <div className="verification-result-check">
      <div
        className={
          passed
            ? "verification-result-check-icon success"
            : "verification-result-check-icon danger"
        }
      >
        {passed ? (
          <CheckCircle2 size={17} />
        ) : (
          <XCircle size={17} />
        )}
      </div>

      <span>{label}</span>

      <strong>
        {passed ? "PASS" : "FAIL"}
      </strong>
    </div>
  );
}

function Section({
  title,
  description,
  children,
}: {
  title: string;
  description?: string;
  children: ReactNode;
}) {
  return (
    <section className="verification-result-card">
      <div className="verification-result-section-heading">
        <div>
          <h4>{title}</h4>

          {description && (
            <p>{description}</p>
          )}
        </div>
      </div>

      <div className="verification-result-check-list">
        {children}
      </div>
    </section>
  );
}

export default function VerificationResult({
  result,
  proofGenerationMs,
}: VerificationResultProps) {
  const issuerChecks =
    result.issuers.flatMap((issuer) => [
      {
        label: `${issuer.role} DID resolved`,
        passed: issuer.did_resolved,
      },
      {
        label: `${issuer.role} credential definition authenticated`,
        passed:
          issuer.credential_definition_authenticated,
      },
      {
        label: `${issuer.role} trusted for profile`,
        passed: issuer.trusted_for_profile,
      },
    ]);

  return (
    <section className="verification-result-wrapper">
      <div
        className={
          result.overall
            ? "verification-result-verdict success"
            : "verification-result-verdict danger"
        }
      >
        <div className="verification-result-verdict-icon">
          {result.overall ? (
            <CheckCircle2 size={34} />
          ) : (
            <XCircle size={34} />
          )}
        </div>

        <div>
          <span>Final Verification Result</span>

          <h3>
            {result.overall
              ? "VERIFIED"
              : "VERIFICATION REJECTED"}
          </h3>

          <p>
            {result.overall
              ? "The submitted proof satisfies the verification policy."
              : "The submitted proof does not satisfy the verification policy."}
          </p>
        </div>
      </div>

      <div className="verification-result-meta">
        <div>
          <span>Result version</span>
          <strong>{result.version}</strong>
        </div>

        <div>
          <span>Policy satisfied</span>
          <strong>
            {result.policy_satisfied
              ? "Yes"
              : "No"}
          </strong>
        </div>

        {proofGenerationMs !== undefined && (
          <div>
            <span>Proof generation</span>

            <strong>
              {proofGenerationMs} ms
            </strong>
          </div>
        )}
      </div>

      <Section
        title="Request Checks"
        description="The verifier confirms that the request is valid and has not already been consumed."
      >
        <CheckRow
          label="Request authenticated"
          passed={
            result.request.authenticated
          }
        />

        <CheckRow
          label="Request is fresh"
          passed={result.request.fresh}
        />

        <CheckRow
          label="Request is not expired"
          passed={
            result.request.not_expired
          }
        />

        <CheckRow
          label="Request not previously consumed"
          passed={
            result.request
              .not_previously_consumed
          }
        />
      </Section>

      <Section
        title="Cryptographic Proof"
        description="The verifier checks the submitted zero-knowledge proof."
      >
        <CheckRow
          label="Cryptographic proof is valid"
          passed={
            result.cryptographic_proof_valid
          }
        />
      </Section>

      <Section
        title="Issuer Verification"
        description="Issuer identity and credential definitions are checked against the verification policy."
      >
        {issuerChecks.map(
          (check, index) => (
            <CheckRow
              key={`${check.label}-${index}`}
              label={check.label}
              passed={check.passed}
            />
          ),
        )}
      </Section>

      <Section
        title="Holder Binding"
        description="The credentials must prove the same hidden holder binding."
      >
        <CheckRow
          label="Same hidden holder binding"
          passed={
            result.holder_binding
              .same_hidden_binding
          }
        />
      </Section>

      <Section
        title="Policy Checks"
        description="Only the required properties are revealed to the verifier."
      >
        <CheckRow
          label="Minimum education level"
          passed={
            result.predicates
              .minimum_education_level
          }
        />

        <CheckRow
          label="Minimum annual income"
          passed={
            result.predicates
              .minimum_income
          }
        />

        <CheckRow
          label="Education currently valid"
          passed={
            result.predicates
              .education_currently_valid
          }
        />

        <CheckRow
          label="Employment currently valid"
          passed={
            result.predicates
              .employment_currently_valid
          }
        />
      </Section>

      <section className="verification-result-card">
        <div className="verification-result-special-row">
          <div className="verification-result-special-icon">
            <ShieldCheck size={20} />
          </div>

          <div>
            <h4>Revocation Status</h4>

            <p>
              Current revocation checking status
              returned by the verifier.
            </p>
          </div>

          <strong>
            {result.revocation_status}
          </strong>
        </div>
      </section>

      {result.reason_codes.length > 0 && (
        <section className="verification-result-card">
          <div className="verification-result-section-heading">
            <div>
              <h4>Reason Codes</h4>

              <p>
                Machine-readable reasons returned
                by the verifier.
              </p>
            </div>
          </div>

          <div className="verification-result-reasons">
            {result.reason_codes.map(
              (reason) => (
                <code key={reason}>
                  {reason}
                </code>
              ),
            )}
          </div>
        </section>
      )}

      <section className="verification-result-privacy">
        <ShieldCheck size={20} />

        <div>
          <strong>
            Privacy-preserving verification
          </strong>

          <p>
            The verifier receives proof of the
            required conditions rather than the
            holder's complete credentials. Exact
            income, hidden education values and
            holder-link secrets remain hidden.
          </p>
        </div>
      </section>
    </section>
  );
}