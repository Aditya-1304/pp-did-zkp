import {
  ClipboardCheck,
  FileKey2,
  Plus,
  ShieldCheck,
} from "lucide-react";

import PageShell from "../components/PageShell";
import StatusBadge from "../components/StatusBadge";

export default function Verifier() {
  return (
    <PageShell
      eyebrow="VERIFIER"
      title="Verifier portal"
      description="Create and monitor privacy-preserving verification requests."
    >
      <section className="verifier-intro-card">
        <div className="verifier-intro-icon">
          <ShieldCheck size={26} />
        </div>

        <div>
          <span className="eyebrow">
            VERIFICATION
          </span>

          <h2>
            Request proof, not private data
          </h2>

          <p>
            The verifier defines the policy it
            needs to check. The holder wallet
            later produces a zero-knowledge proof
            against that policy.
          </p>
        </div>
      </section>

      <section className="verifier-layout">
        <article className="verifier-create-card">
          <div className="card-heading">
            <div>
              <span className="eyebrow">
                REQUEST
              </span>

              <h2>
                Create verification request
              </h2>
            </div>

            <Plus size={20} />
          </div>

          <p>
            The request creation form will use
            the existing verifier API and expose
            only supported policy fields.
          </p>

          <div className="policy-preview">
            <PolicyRow
              label="Education"
              value="ISCED 6–8"
            />

            <PolicyRow
              label="Minimum income"
              value="Configurable"
            />

            <PolicyRow
              label="Current validity"
              value="Required"
            />

            <PolicyRow
              label="Same-holder binding"
              value="Required"
            />
          </div>

          <button
            type="button"
            className="primary-button"
            disabled
          >
            Create Verification Request
          </button>

          <span className="disabled-note">
            API integration is added in F12.
          </span>
        </article>

        <article className="verifier-status-card">
          <div className="card-heading">
            <div>
              <span className="eyebrow">
                REQUEST STATUS
              </span>

              <h2>
                Waiting for a request
              </h2>
            </div>

            <ClipboardCheck size={20} />
          </div>

          <div className="empty-state">
            <div className="empty-state-icon">
              <FileKey2 size={22} />
            </div>

            <strong>
              No active request
            </strong>

            <p>
              Create a verification request to
              receive a request ID and monitor
              the holder's response.
            </p>

            <StatusBadge
              label="WAITING"
              tone="warning"
            />
          </div>
        </article>
      </section>
    </PageShell>
  );
}

function PolicyRow({
  label,
  value,
}: {
  label: string;
  value: string;
}) {
  return (
    <div className="policy-preview-row">
      <span>{label}</span>

      <strong>{value}</strong>
    </div>
  );
}