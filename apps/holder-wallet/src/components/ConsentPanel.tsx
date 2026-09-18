import type { VerificationRequestInspection } from "../types";
import DisclosureList from "./DisclosureList";

interface ConsentPanelProps {
  inspection: VerificationRequestInspection;
  busy: boolean;
  onDecline: () => void;
  onApprove: () => void;
}

export default function ConsentPanel({
  inspection,
  busy,
  onDecline,
  onApprove,
}: ConsentPanelProps) {
  return (
    <section className="consent-panel">
      <div className="consent-header">
        <div>
          <span className="eyebrow">Verification Consent</span>

          <h2>Review Before Sharing</h2>

          <p>
            Review what this verification request will reveal, prove
            privately, and keep hidden.
          </p>
        </div>

        <div className="consent-badge">
          Your choice
        </div>
      </div>

      <div className="disclosure-list">
        <div className="disclosure-section">
          <div className="disclosure-section-header">
            <span className="disclosure-icon">👁</span>

            <div>
              <h4>Verifier Will Learn</h4>
              <p>
                Information that will be directly disclosed.
              </p>
            </div>
          </div>

          <DisclosureList items={inspection.will_reveal} />
        </div>

        <div className="disclosure-section">
          <div className="disclosure-section-header">
            <span className="disclosure-icon">🔐</span>

            <div>
              <h4>Proved Privately</h4>
              <p>
                Facts proven without revealing the underlying value.
              </p>
            </div>
          </div>

          <DisclosureList items={inspection.will_prove_privately} />
        </div>

        <div className="disclosure-section">
          <div className="disclosure-section-header">
            <span className="disclosure-icon">🙈</span>

            <div>
              <h4>Remains Hidden</h4>
              <p>
                Information that stays private from the verifier.
              </p>
            </div>
          </div>

          <DisclosureList items={inspection.kept_hidden} />
        </div>
      </div>

      <div className="consent-actions">
        <button
          type="button"
          className="button button-secondary"
          onClick={onDecline}
          disabled={busy}
        >
          Decline
        </button>

        <button
          type="button"
          className="button button-primary"
          onClick={onApprove}
          disabled={busy}
        >
          {busy ? "Creating Proof..." : "Approve & Create Proof"}
        </button>
      </div>

      <p className="consent-note">
        Review the disclosure details carefully before approving the
        verification request.
      </p>
    </section>
  );
}