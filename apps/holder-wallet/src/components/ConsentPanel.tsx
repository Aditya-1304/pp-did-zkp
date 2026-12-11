import type {
  ReactNode,
} from "react";

import type {
  VerificationRequestInspection,
} from "../types";
import Icon from "./Icon";

interface ConsentPanelProps {
  inspection:
    VerificationRequestInspection;

  busy:
    boolean;

  onDecline:
    () => void;

  onApprove:
    () => void;
}

type DisclosureItemProps = {
  children:
    ReactNode;
};

function DisclosureItem({
  children,
}: DisclosureItemProps) {
  return (
    <li>
      <span className="disclosure-check">
        ✓
      </span>

      <span>
        {children}
      </span>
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
  className:
    string;

  icon:
    string;

  title:
    string;

  description:
    string;

  children:
    ReactNode;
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

          <h3>
            {title}
          </h3>

          <p>
            {description}
          </p>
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
            This disclosure summary was
            constructed by the Rust wallet
            after authenticating the verifier
            request and issuer definitions.
          </p>
        </div>

        <div className="consent-badge">
          Your choice
        </div>
      </div>

      <div className="consent-privacy-summary">
        <strong>
          The verifier receives proof and
          verification outcomes, not your
          underlying private credential values.
        </strong>

        <span>
          Review the authenticated request
          context before approving.
        </span>
      </div>

      <div className="consent-disclosure-grid">
        <DisclosureSection
          className="will-learn"
          icon="◉"
          title="Verifier Will Learn"
          description="Information and outcomes visible to the verifier."
        >
          {inspection
            .will_reveal
            .map(
              (
                item,
              ) => (
                <DisclosureItem
                  key={
                    item
                  }
                >
                  {item}
                </DisclosureItem>
              ),
            )}
        </DisclosureSection>

        <DisclosureSection
          className="proved-privately"
          icon="✓"
          title="Proved Privately"
          description="Conditions established cryptographically without revealing their hidden source values."
        >
          {inspection
            .will_prove_privately
            .map(
              (
                item,
              ) => (
                <DisclosureItem
                  key={
                    item
                  }
                >
                  {item}
                </DisclosureItem>
              ),
            )}
        </DisclosureSection>

        <DisclosureSection
          className="remains-hidden"
          icon="●"
          title="Remains Hidden"
          description="Sensitive credential values and identifiers that remain inside the holder wallet."
        >
          {inspection
            .kept_hidden
            .map(
              (
                item,
              ) => (
                <DisclosureItem
                  key={
                    item
                  }
                >
                  {item}
                </DisclosureItem>
              ),
            )}
        </DisclosureSection>
      </div>

      <div className="consent-security-note">
        <div className="consent-security-icon">
          <Icon name="key" size={20} />
        </div>

        <div>
          <strong>
            Privacy-preserving verification
          </strong>

          <p>
            Approval invokes the existing
            local Rust proof-generation flow.
            React does not receive the raw
            credentials, holder link secret,
            witness material or presentation
            bytes.
          </p>
        </div>
      </div>

      <div className="consent-actions">
        <button
          type="button"
          className="secondary-button"
          onClick={
            onDecline
          }
          disabled={
            busy
          }
        >
          Decline
        </button>

        <button
          type="button"
          className="primary-button consent-approve-button"
          onClick={
            onApprove
          }
          disabled={
            busy
          }
        >
          {busy
            ? "Generating Zero-Knowledge Proof..."
            : "Approve & Generate Zero-Knowledge Proof"}
        </button>
      </div>

      <p className="consent-note">
        Declining does not generate or submit a
        presentation.
      </p>
    </section>
  );
}