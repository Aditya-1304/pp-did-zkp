import type {
  VerificationRequestInspection,
} from "../types";
import DisclosureList from "./DisclosureList";

type ConsentPanelProps = {
  inspection: VerificationRequestInspection;
  onDecline: () => void;
  onApprove: () => void;
  busy?: boolean;
};

export default function ConsentPanel({
  inspection,
  onDecline,
  onApprove,
  busy = false,
}: ConsentPanelProps) {
  return (
    <section className="consent-panel">
      <div className="consent-header">
        <div>
          <span className="section-kicker">
            HOLDER CONSENT
          </span>

          <h2>
            Review what will be shared
          </h2>

          <p>
            Your wallet will create the proof
            locally. Review the request before
            approving it.
          </p>
        </div>
      </div>

      <div className="consent-columns">
        <article className="disclosure-card learn">
          <div className="disclosure-card-heading">
            <span className="disclosure-icon">
              👁
            </span>

            <div>
              <h3>
                Verifier Will Learn
              </h3>

              <p>
                Information that can be
                disclosed as part of the
                verification result.
              </p>
            </div>
          </div>

          <DisclosureList
            items={
              inspection.will_reveal
            }
          />
        </article>

        <article className="disclosure-card prove">
          <div className="disclosure-card-heading">
            <span className="disclosure-icon">
              ✓
            </span>

            <div>
              <h3>
                Proved Privately
              </h3>

              <p>
                Facts proven without revealing
                the underlying values.
              </p>
            </div>
          </div>

          <DisclosureList
            items={
              inspection.will_prove_privately
            }
          />
        </article>

        <article className="disclosure-card hidden">
          <div className="disclosure-card-heading">
            <span className="disclosure-icon">
              🔒
            </span>

            <div>
              <h3>
                Remains Hidden
              </h3>

              <p>
                Sensitive credential material
                stays inside the wallet.
              </p>
            </div>
          </div>

          <DisclosureList
            items={inspection.kept_hidden}
          />
        </article>
      </div>

      <div className="consent-actions">
        <button
          type="button"
          className="secondary-button"
          disabled={busy}
          onClick={onDecline}
        >
          Decline
        </button>

        <button
          type="button"
          className="primary-button"
          disabled={busy}
          onClick={onApprove}
        >
          {busy
            ? "Generating proof..."
            : "Approve & Generate Zero-Knowledge Proof"}
        </button>
      </div>
    </section>
  );
}