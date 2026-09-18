import {
  BarChart3,
  FlaskConical,
  LockKeyhole,
  Timer,
} from "lucide-react";

import PageShell from "../components/PageShell";

const scenarios = [
  "B0 Full Disclosure",
  "B1 Education Proof Only",
  "B2 Employment Proof Only",
  "B3 Independent Proofs",
  "B4 Compound Proof Without Same-Holder Equality",
  "B5 Final Compound Proof",
  "B6 Compound Proof With Disclosure Variant",
];

export default function Research() {
  return (
    <PageShell
      eyebrow="RESEARCH"
      title="Research & evaluation"
      description="A presentation layer for the project's measured proof and verification results."
    >
      <section className="research-intro">
        <div className="research-icon">
          <FlaskConical size={25} />
        </div>

        <div>
          <span className="eyebrow">
            EVALUATION
          </span>

          <h2>
            Privacy and verification
            performance
          </h2>

          <p>
            Benchmark results shown here must
            come from the project's recorded
            benchmark artifacts. This page does
            not invent or estimate measurements.
          </p>
        </div>
      </section>

      <section className="section-block compact">
        <div className="section-heading">
          <div>
            <span className="eyebrow">
              SCENARIOS
            </span>

            <h2>
              Evaluation scenarios
            </h2>
          </div>
        </div>

        <div className="scenario-grid">
          {scenarios.map(
            (scenario, index) => (
              <article
                className="scenario-card"
                key={scenario}
              >
                <span>
                  B{index}
                </span>

                <strong>
                  {scenario.replace(
                    /^B\d+\s/,
                    "",
                  )}
                </strong>

                <small>
                  Benchmark data loaded
                  during evaluation
                </small>
              </article>
            ),
          )}
        </div>
      </section>

      <section className="metrics-grid">
        <MetricCard
          icon={<Timer size={20} />}
          title="Proof generation"
          description="Measured proof-generation time"
        />

        <MetricCard
          icon={<BarChart3 size={20} />}
          title="Verification time"
          description="Measured verifier processing time"
        />

        <MetricCard
          icon={<LockKeyhole size={20} />}
          title="Proof size"
          description="Measured serialized presentation size"
        />

        <MetricCard
          icon={<BarChart3 size={20} />}
          title="End-to-end verification"
          description="Measured complete verification duration"
        />
      </section>

      <section className="comparison-card">
        <div>
          <span className="eyebrow">
            MILESTONE 9
          </span>

          <h2>
            B5 vs B7
          </h2>

          <p>
            The research view can compare the
            available revocation-extension
            measurements without implying that
            B7 is enabled in the mandatory B5
            live flow.
          </p>
        </div>

        <div className="comparison-placeholder">
          <span>
            Benchmark measurements
          </span>

          <strong>
            Loaded from project data
          </strong>
        </div>
      </section>
    </PageShell>
  );
}

function MetricCard({
  icon,
  title,
  description,
}: {
  icon: React.ReactNode;
  title: string;
  description: string;
}) {
  return (
    <article className="metric-card">
      <div className="metric-icon">
        {icon}
      </div>

      <h3>{title}</h3>

      <p>{description}</p>

      <span className="metric-value-placeholder">
        No value loaded
      </span>
    </article>
  );
}