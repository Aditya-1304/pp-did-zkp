import {
  ArrowRight,
  Building2,
  CheckCircle2,
  Fingerprint,
  GraduationCap,
  LockKeyhole,
  ShieldCheck,
  WalletCards,
} from "lucide-react";

type HomeProps = {
  onNavigate: (
    page:
      | "system"
      | "university"
      | "employer"
      | "verifier"
      | "research",
  ) => void;
};

export default function Home({
  onNavigate,
}: HomeProps) {
  return (
    <main>
      <section className="hero-section">
        <div className="hero-copy">
          <span className="eyebrow">
            PP-DID-ZKP
          </span>

          <h1>
            Privacy-Preserving
            <br />
            Decentralized Identity
            <br />
            Verification
          </h1>

          <p className="hero-lead">
            Verify what matters.
            <br />
            Reveal nothing else.
          </p>

          <p className="hero-description">
            A research prototype for
            privacy-preserving identity
            verification using decentralized
            identifiers, verifiable credentials,
            blind issuance and zero-knowledge
            proofs.
          </p>

          <div className="hero-actions">
            <button
              type="button"
              className="primary-button"
              onClick={() =>
                onNavigate("verifier")
              }
            >
              Open Verifier
              <ArrowRight size={16} />
            </button>

            <button
              type="button"
              className="secondary-button"
              onClick={() =>
                onNavigate("system")
              }
            >
              View System
            </button>
          </div>
        </div>

        <div className="hero-visual">
          <div className="privacy-card">
            <div className="privacy-card-icon">
              <ShieldCheck
                size={30}
              />
            </div>

            <span>
              PRIVACY BOUNDARY
            </span>

            <strong>
              Proof instead of disclosure
            </strong>

            <p>
              The holder wallet keeps
              credential data private and
              sends the verifier a
              cryptographic proof.
            </p>

            <div className="privacy-lines">
              <div>
                <span />
                Credential data
              </div>

              <div>
                <span />
                Private witness
              </div>

              <div>
                <span className="line-safe" />
                Verification proof
              </div>
            </div>
          </div>
        </div>
      </section>

      <section className="section-block">
        <div className="section-heading">
          <div>
            <span className="eyebrow">
              SYSTEM FLOW
            </span>

            <h2>
              Credentials stay with the holder
            </h2>
          </div>

          <p>
            The verifier receives the result
            it needs without receiving the
            underlying private credential data.
          </p>
        </div>

        <div className="flow-grid">
          <FlowCard
            icon={
              <GraduationCap size={23} />
            }
            number="01"
            title="University"
            description="Issues an education credential to the holder."
            tone="blue"
          />

          <FlowArrow />

          <FlowCard
            icon={
              <WalletCards size={23} />
            }
            number="02"
            title="Holder Wallet"
            description="Stores credentials and creates the private proof."
            tone="neutral"
          />

          <FlowArrow />

          <FlowCard
            icon={
              <Building2 size={23} />
            }
            number="03"
            title="Employer"
            description="Issues an employment credential to the holder."
            tone="amber"
          />

          <FlowArrow />

          <FlowCard
            icon={
              <Fingerprint size={23} />
            }
            number="04"
            title="Verifier"
            description="Receives a proof and evaluates the requested policy."
            tone="green"
          />
        </div>
      </section>

      <section className="section-block">
        <div className="feature-grid">
          <FeatureCard
            icon={
              <LockKeyhole size={21} />
            }
            title="Private by design"
            text="Sensitive credential values remain inside the holder wallet."
          />

          <FeatureCard
            icon={
              <ShieldCheck size={21} />
            }
            title="Zero-knowledge verification"
            text="The holder can prove policy conditions without revealing the underlying values."
          />

          <FeatureCard
            icon={
              <CheckCircle2 size={21} />
            }
            title="Verifiable trust"
            text="Issuer identities and credential definitions are authenticated before verification."
          />
        </div>
      </section>

      <section className="callout-section">
        <div>
          <span className="eyebrow">
            RESEARCH PROTOTYPE
          </span>

          <h2>
            Explore the complete demonstration
          </h2>

          <p>
            Inspect the participating services,
            issuer information, verifier flow
            and evaluation results.
          </p>
        </div>

        <button
          type="button"
          className="secondary-button"
          onClick={() =>
            onNavigate("research")
          }
        >
          View Research
          <ArrowRight size={16} />
        </button>
      </section>
    </main>
  );
}

function FlowCard({
  icon,
  number,
  title,
  description,
  tone,
}: {
  icon: React.ReactNode;
  number: string;
  title: string;
  description: string;
  tone:
    | "blue"
    | "neutral"
    | "amber"
    | "green";
}) {
  return (
    <article
      className={`flow-card ${tone}`}
    >
      <div className="flow-card-top">
        <span className="flow-number">
          {number}
        </span>

        <span className="flow-icon">
          {icon}
        </span>
      </div>

      <h3>{title}</h3>

      <p>{description}</p>
    </article>
  );
}

function FlowArrow() {
  return (
    <div
      className="flow-arrow"
      aria-hidden="true"
    >
      <ArrowRight size={17} />
    </div>
  );
}

function FeatureCard({
  icon,
  title,
  text,
}: {
  icon: React.ReactNode;
  title: string;
  text: string;
}) {
  return (
    <article className="feature-card">
      <div className="feature-icon">
        {icon}
      </div>

      <h3>{title}</h3>

      <p>{text}</p>
    </article>
  );
}