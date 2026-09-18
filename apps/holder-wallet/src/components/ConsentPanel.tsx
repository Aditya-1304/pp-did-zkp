import type { VerificationRequestInspection } from "../types";

interface ConsentPanelProps {
  inspection: VerificationRequestInspection;
  busy: boolean;
  onDecline: () => void;
  onApprove: () => void;
}

type DisclosureItemProps = {
  children: React.ReactNode;
};

function DisclosureItem({
  children,
}: DisclosureItemProps) {
  return (
    <li>
      <span className="disclosure-check">
        ✓
      </span>

      <span>{children}</span>
    </li>
  );
}

function DisclosureSection({
  className,
  icon,
  title,
  description,
  children,
}: {
  className: string;
  icon: string;
  title: string;
  description: string;
  children: React.ReactNode;
}) {
  return (
    <article
      className={`consent-disclosure ${className}`}
    >
      <div className="consent-disclosure-header">
        <div className="consent-disclosure-icon">
          {icon}
        </div>

        <div>
          <span className="consent-disclosure-kicker">
            PRIVACY
          </span>

          <h3>{title}</h3>

          <p>{description}</p>
        </div>
      </div>

      <ul className="consent-disclosure-list">
        {children}
      </ul>
    </article>
  );
}

export default function ConsentPanel({
  inspection,
  busy,
  onDecline,
  onApprove,
}: ConsentPanelProps) {
  const educationPolicy =
    `Education requirement: ISCED ${inspection.minimum_isced_level}-${inspection.maximum_isced_level}`;

  const incomePolicy =
    "Income requirement satisfied";

  const sameHolderPolicy =
    "Same hidden holder binding";

  const educationValidity =
    "Education credential currently valid";

  const employmentValidity =
    "Employment credential currently valid";

  return (
    <section
      className="consent-panel"
      aria-labelledby="consent-title"
    >
      <div className="consent-header">
        <div className="consent-header-copy">
          <span className="section-kicker">
            FINAL PRIVACY DECISION
          </span>

          <h2 id="consent-title">
            Review Before Sharing
          </h2>

          <p>
            Your wallet will generate a
            zero-knowledge proof only after you
            approve this request.
          </p>
        </div>

        <div className="consent-badge">
          Your choice
        </div>
      </div>

      <div className="consent-privacy-summary">
        <strong>
          The verifier receives proof, not your
          underlying private credential values.
        </strong>

        <span>
          Review each section before approving.
        </span>
      </div>

      <div className="consent-disclosure-grid">
        <DisclosureSection
          className="will-learn"
          icon="◉"
          title="Verifier Will Learn"
          description="Information that can be disclosed as part of the verification result."
        >
          <DisclosureItem>
            University issuer identity
          </DisclosureItem>

          <DisclosureItem>
            Employer issuer identity
          </DisclosureItem>

          <DisclosureItem>
            Credential profiles
          </DisclosureItem>

          <DisclosureItem>
            Verification policy
          </DisclosureItem>

          <DisclosureItem>
            Final policy result
          </DisclosureItem>
        </DisclosureSection>

        <DisclosureSection
          className="proved-privately"
          icon="✓"
          title="Proved Privately"
          description="Facts established by the zero-knowledge proof without revealing their underlying values."
        >
          <DisclosureItem>
            {educationPolicy}
          </DisclosureItem>

          <DisclosureItem>
            {incomePolicy}
          </DisclosureItem>

          <DisclosureItem>
            {sameHolderPolicy}
          </DisclosureItem>

          <DisclosureItem>
            {educationValidity}
          </DisclosureItem>

          <DisclosureItem>
            {employmentValidity}
          </DisclosureItem>
        </DisclosureSection>

        <DisclosureSection
          className="remains-hidden"
          icon="●"
          title="Remains Hidden"
          description="Sensitive credential values and identifiers remain inside the holder wallet."
        >
          <DisclosureItem>
            Exact annual income
          </DisclosureItem>

          <DisclosureItem>
            Exact ISCED value
          </DisclosureItem>

          <DisclosureItem>
            Holder link secret
          </DisclosureItem>

          <DisclosureItem>
            Complete education credential
          </DisclosureItem>

          <DisclosureItem>
            Complete employment credential
          </DisclosureItem>

          <DisclosureItem>
            Revocation identifier
          </DisclosureItem>
        </DisclosureSection>
      </div>

      <div className="consent-security-note">
        <div className="consent-security-icon">
          🔐
        </div>

        <div>
          <strong>
            Privacy-preserving verification
          </strong>

          <p>
            Approving this request allows the
            existing wallet backend to generate
            the proof. The underlying credential
            values are not sent to this screen.
          </p>
        </div>
      </div>

      <div className="consent-actions">
        <button
          type="button"
          className="secondary-button"
          onClick={onDecline}
          disabled={busy}
        >
          Decline
        </button>

        <button
          type="button"
          className="primary-button consent-approve-button"
          onClick={onApprove}
          disabled={busy}
        >
          {busy
            ? "Generating Zero-Knowledge Proof..."
            : "Approve & Generate Zero-Knowledge Proof"}
        </button>
      </div>

      <p className="consent-note">
        You can decline this request without
        generating a proof.
      </p>
    </section>
  );
}