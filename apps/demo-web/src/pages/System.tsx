import {
  Activity,
  Monitor,
  Server,
  ShieldCheck,
} from "lucide-react";

import PageShell from "../components/PageShell";
import StatusBadge from "../components/StatusBadge";

const services = [
  {
    name: "University Issuer",
    endpoint: "127.0.0.1:8101",
    description:
      "Education credential issuer",
  },
  {
    name: "Employer Issuer",
    endpoint: "127.0.0.1:8102",
    description:
      "Employment credential issuer",
  },
  {
    name: "Verifier Service",
    endpoint: "127.0.0.1:8200",
    description:
      "Verification request and proof verification service",
  },
];

export default function System() {
  return (
    <PageShell
      eyebrow="SYSTEM"
      title="System overview"
      description="The PP-DID-ZKP demonstration consists of issuer services, a holder wallet and a verifier service."
    >
      <section className="system-banner">
        <div className="system-banner-icon">
          <ShieldCheck size={25} />
        </div>

        <div>
          <span className="eyebrow">
            ARCHITECTURE
          </span>

          <h2>
            Privacy-preserving verification
          </h2>

          <p>
            Credentials are issued by trusted
            services and stored in the holder
            wallet. The verifier receives a
            proof rather than the complete
            credential.
          </p>
        </div>
      </section>

      <section className="section-block compact">
        <div className="section-heading">
          <div>
            <span className="eyebrow">
              SERVICES
            </span>

            <h2>
              Demonstration services
            </h2>
          </div>
        </div>

        <div className="service-grid">
          {services.map((service) => (
            <article
              className="service-card"
              key={service.name}
            >
              <div className="service-card-top">
                <div className="service-icon">
                  <Server size={20} />
                </div>

                <StatusBadge
                  label="UNAVAILABLE"
                  tone="warning"
                />
              </div>

              <h3>{service.name}</h3>

              <p>
                {service.description}
              </p>

              <code>
                {service.endpoint}
              </code>
            </article>
          ))}
        </div>
      </section>

      <section className="section-block compact">
        <div className="system-wallet-card">
          <div className="system-wallet-icon">
            <Monitor size={22} />
          </div>

          <div>
            <span className="eyebrow">
              HOLDER
            </span>

            <h3>
              Holder Wallet
            </h3>

            <p>
              Desktop Tauri application that
              stores credentials and performs
              local proof generation.
            </p>
          </div>

          <div className="system-wallet-status">
            <Activity size={16} />

            <span>
              Desktop application
            </span>
          </div>
        </div>
      </section>
    </PageShell>
  );
}