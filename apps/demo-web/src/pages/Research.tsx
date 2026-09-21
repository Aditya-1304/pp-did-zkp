import type {
  ReactNode,
} from "react";

import {
  BarChart3,
  CheckCircle2,
  Clock3,
  Cpu,
  FlaskConical,
  LockKeyhole,
  MemoryStick,
  ShieldCheck,
} from "lucide-react";

import PageShell from
  "../components/PageShell";

type BenchmarkScenario = {
  id: string;

  name: string;

  description: string;

  disclosed: number;

  proveMs: number;

  verifyMs: number;

  endToEndMs: number;

  serializedBytes: number;

  wireBytes: number;

  memoryKib: number;
};

const benchmarkScenarios:
  BenchmarkScenario[] = [
    {
      id: "B0",

      name:
        "Full Disclosure",

      description:
        "Complete credential payload transferred to the verifier.",

      disclosed:
        14,

      proveMs:
        0.271,

      verifyMs:
        5.992,

      endToEndMs:
        6.265,

      serializedBytes:
        6404,

      wireBytes:
        6404,

      memoryKib:
        12000,
    },

    {
      id: "B1",

      name:
        "Education Proof Only",

      description:
        "Private education proof with validity and education predicate.",

      disclosed:
        0,

      proveMs:
        693.344,

      verifyMs:
        68.565,

      endToEndMs:
        762.004,

      serializedBytes:
        4046,

      wireBytes:
        5395,

      memoryKib:
        12096,
    },

    {
      id: "B2",

      name:
        "Employment Proof Only",

      description:
        "Private employment and income proof with validity checks.",

      disclosed:
        0,

      proveMs:
        479.831,

      verifyMs:
        49.565,

      endToEndMs:
        529.304,

      serializedBytes:
        3925,

      wireBytes:
        5234,

      memoryKib:
        12096,
    },

    {
      id: "B3",

      name:
        "Independent Proofs",

      description:
        "Education and employment proofs generated independently.",

      disclosed:
        0,

      proveMs:
        1140.312,

      verifyMs:
        114.717,

      endToEndMs:
        1255.726,

      serializedBytes:
        7971,

      wireBytes:
        10629,

      memoryKib:
        12288,
    },

    {
      id: "B4",

      name:
        "Compound Without Equality",

      description:
        "Compound presentation without same-holder equality.",

      disclosed:
        0,

      proveMs:
        1214.684,

      verifyMs:
        121.661,

      endToEndMs:
        1338.521,

      serializedBytes:
        7937,

      wireBytes:
        10583,

      memoryKib:
        12304,
    },

    {
      id: "B5",

      name:
        "Final Compound Proof",

      description:
        "Compound proof with hidden predicates and same-holder binding.",

      disclosed:
        0,

      proveMs:
        1224.483,

      verifyMs:
        125.520,

      endToEndMs:
        1351.207,

      serializedBytes:
        7982,

      wireBytes:
        10643,

      memoryKib:
        12324,
    },

    {
      id: "B6",

      name:
        "Compound + Disclosed Degree",

      description:
        "Final compound proof with selective degree disclosure.",

      disclosed:
        1,

      proveMs:
        1231.306,

      verifyMs:
        126.182,

      endToEndMs:
        1358.984,

      serializedBytes:
        8011,

      wireBytes:
        10682,

      memoryKib:
        12340,
    },
  ];

const environment = {
  cpu:
    "13th Gen Intel(R) Core(TM) i7-13620H",

  samples:
    300,

  build:
    "Release benchmark",

  benchmark:
    "Milestone 8",
};

function formatMs(
  value: number,
) {
  if (
    value < 1
  ) {
    return `${value.toFixed(
      3,
    )} ms`;
  }

  return `${value.toFixed(
    1,
  )} ms`;
}

function formatBytes(
  bytes: number,
) {
  return `${bytes.toLocaleString()} B`;
}

function formatMemory(
  kib: number,
) {
  return `${(
    kib / 1024
  ).toFixed(
    1,
  )} MiB`;
}

function MetricCard({
  icon,
  title,
  description,
  value,
}: {
  icon:
    ReactNode;

  title:
    string;

  description:
    string;

  value:
    string;
}) {
  return (
    <article className="metric-card">
      <div className="metric-icon">
        {icon}
      </div>

      <h3>
        {title}
      </h3>

      <p>
        {description}
      </p>

      <strong className="research-metric-value">
        {value}
      </strong>
    </article>
  );
}

function BenchmarkBar({
  label,
  value,
  maximum,
  unit,
}: {
  label:
    string;

  value:
    number;

  maximum:
    number;

  unit:
    string;
}) {
  const width =
    Math.max(
      4,

      Math.min(
        100,

        (
          value
          / maximum
        )
        * 100,
      ),
    );

  return (
    <div className="benchmark-bar-row">
      <div className="benchmark-bar-label">
        <span>
          {label}
        </span>

        <strong>
          {value.toFixed(
            1,
          )}{" "}
          {unit}
        </strong>
      </div>

      <div className="benchmark-bar-track">
        <div
          className="benchmark-bar-fill"
          style={{
            width:
              `${width}%`,
          }}
        />
      </div>
    </div>
  );
}

export default function Research() {
  const finalCompound =
    benchmarkScenarios
      .find(
        (
          scenario,
        ) =>
          scenario.id
          === "B5",
      );

  const compoundWithoutEquality =
    benchmarkScenarios
      .find(
        (
          scenario,
        ) =>
          scenario.id
          === "B4",
      );

  const equalityOverhead =
    finalCompound
    && compoundWithoutEquality
      ? finalCompound
          .proveMs
        - compoundWithoutEquality
          .proveMs
      : 0;

  return (
    <PageShell
      eyebrow="RESEARCH"
      title="Research & evaluation"
      description="Measured benchmark results for the privacy-preserving DID verification system."
    >
      <section className="research-intro">
        <div className="research-icon">
          <FlaskConical
            size={25}
          />
        </div>

        <div>
          <span className="eyebrow">
            EVALUATION
          </span>

          <h2>
            Privacy, performance and
            verification
          </h2>

          <p>
            This page presents recorded
            Milestone 8 benchmark
            measurements from the repository.
            Values are not generated or
            estimated by the frontend.
          </p>
        </div>
      </section>

      <section className="comparison-card">
        <div>
          <span className="eyebrow">
            BENCHMARK PROVENANCE
          </span>

          <h2>
            Development benchmark evidence
          </h2>

          <p>
            The committed Milestone 8 campaign
            contains 300 samples per scenario
            and was recorded from a dirty Git
            working tree. It is suitable for
            development and research evidence,
            but the final publication benchmark
            should be rerun from the frozen
            clean implementation.
          </p>
        </div>

        <div className="comparison-placeholder">
          <span>
            Dataset
          </span>

          <strong>
            MILESTONE 8
          </strong>

          <small>
            Recorded repository evidence
          </small>
        </div>
      </section>

      <section className="research-environment">
        <div className="research-environment-heading">
          <div>
            <span className="eyebrow">
              BENCHMARK ENVIRONMENT
            </span>

            <h2>
              Measurement context
            </h2>
          </div>

          <span className="research-source-badge">
            RECORDED DATA
          </span>
        </div>

        <div className="research-environment-grid">
          <div>
            <Cpu
              size={17}
            />

            <span>
              CPU
            </span>

            <strong>
              {environment.cpu}
            </strong>
          </div>

          <div>
            <BarChart3
              size={17}
            />

            <span>
              Samples
            </span>

            <strong>
              {environment.samples}
              {" "}
              / scenario
            </strong>
          </div>

          <div>
            <ShieldCheck
              size={17}
            />

            <span>
              Build
            </span>

            <strong>
              {environment.build}
            </strong>
          </div>

          <div>
            <FlaskConical
              size={17}
            />

            <span>
              Dataset
            </span>

            <strong>
              {environment.benchmark}
            </strong>
          </div>
        </div>
      </section>

      <section className="section-block compact">
        <div className="section-heading">
          <div>
            <span className="eyebrow">
              SCENARIOS
            </span>

            <h2>
              Evaluation ladder
            </h2>
          </div>

          <p>
            The scenarios isolate disclosure,
            compound-proof cost and
            same-holder equality.
          </p>
        </div>

        <div className="scenario-grid">
          {benchmarkScenarios
            .map(
              (
                scenario,
              ) => (
                <article
                  className="scenario-card research-scenario-card"
                  key={
                    scenario.id
                  }
                >
                  <div className="research-scenario-top">
                    <span>
                      {scenario.id}
                    </span>

                    <CheckCircle2
                      size={16}
                    />
                  </div>

                  <strong>
                    {scenario.name}
                  </strong>

                  <small>
                    {scenario.description}
                  </small>

                  <div className="scenario-stat">
                    <span>
                      Disclosed
                    </span>

                    <strong>
                      {scenario.disclosed}
                      {" "}
                      attribute
                      {scenario.disclosed
                        === 1
                        ? ""
                        : "s"}
                    </strong>
                  </div>
                </article>
              ),
            )}
        </div>
      </section>

      <section className="section-block compact">
        <div className="section-heading">
          <div>
            <span className="eyebrow">
              PERFORMANCE
            </span>

            <h2>
              Measured metrics
            </h2>
          </div>

          <p>
            Median values from the recorded
            benchmark summary.
          </p>
        </div>

        <div className="metrics-grid">
          <MetricCard
            icon={
              <Clock3
                size={20}
              />
            }
            title="B5 proof generation"
            description="Median cryptographic proving time"
            value={
              finalCompound
                ? formatMs(
                    finalCompound
                      .proveMs,
                  )
                : "—"
            }
          />

          <MetricCard
            icon={
              <ShieldCheck
                size={20}
              />
            }
            title="B5 verification"
            description="Median verifier processing time"
            value={
              finalCompound
                ? formatMs(
                    finalCompound
                      .verifyMs,
                  )
                : "—"
            }
          />

          <MetricCard
            icon={
              <LockKeyhole
                size={20}
              />
            }
            title="B5 serialized proof"
            description="Serialized presentation payload size"
            value={
              finalCompound
                ? formatBytes(
                    finalCompound
                      .serializedBytes,
                  )
                : "—"
            }
          />

          <MetricCard
            icon={
              <MemoryStick
                size={20}
              />
            }
            title="B5 peak memory"
            description="Median proving RSS"
            value={
              finalCompound
                ? formatMemory(
                    finalCompound
                      .memoryKib,
                  )
                : "—"
            }
          />
        </div>
      </section>

      <section className="section-block compact">
        <div className="section-heading">
          <div>
            <span className="eyebrow">
              COMPARISON
            </span>

            <h2>
              Benchmark performance
            </h2>
          </div>

          <p>
            Lower values indicate lower
            processing time or smaller wire
            representation.
          </p>
        </div>

        <div className="research-chart-grid">
          <article className="research-chart-card">
            <div className="research-chart-heading">
              <div>
                <span className="eyebrow">
                  PROVING
                </span>

                <h3>
                  Proof generation time
                </h3>
              </div>

              <Clock3
                size={19}
              />
            </div>

            <div className="benchmark-bars">
              {benchmarkScenarios
                .map(
                  (
                    scenario,
                  ) => (
                    <BenchmarkBar
                      key={
                        scenario.id
                      }
                      label={
                        scenario.id
                      }
                      value={
                        scenario
                          .proveMs
                      }
                      maximum={
                        1250
                      }
                      unit="ms"
                    />
                  ),
                )}
            </div>
          </article>

          <article className="research-chart-card">
            <div className="research-chart-heading">
              <div>
                <span className="eyebrow">
                  VERIFICATION
                </span>

                <h3>
                  Verification time
                </h3>
              </div>

              <ShieldCheck
                size={19}
              />
            </div>

            <div className="benchmark-bars">
              {benchmarkScenarios
                .map(
                  (
                    scenario,
                  ) => (
                    <BenchmarkBar
                      key={
                        scenario.id
                      }
                      label={
                        scenario.id
                      }
                      value={
                        scenario
                          .verifyMs
                      }
                      maximum={
                        130
                      }
                      unit="ms"
                    />
                  ),
                )}
            </div>
          </article>

          <article className="research-chart-card">
            <div className="research-chart-heading">
              <div>
                <span className="eyebrow">
                  WIRE SIZE
                </span>

                <h3>
                  Encoded presentation size
                </h3>
              </div>

              <LockKeyhole
                size={19}
              />
            </div>

            <div className="benchmark-bars">
              {benchmarkScenarios
                .map(
                  (
                    scenario,
                  ) => (
                    <BenchmarkBar
                      key={
                        scenario.id
                      }
                      label={
                        scenario.id
                      }
                      value={
                        scenario
                          .wireBytes
                      }
                      maximum={
                        11_000
                      }
                      unit="B"
                    />
                  ),
                )}
            </div>
          </article>

          <article className="research-chart-card">
            <div className="research-chart-heading">
              <div>
                <span className="eyebrow">
                  END TO END
                </span>

                <h3>
                  Complete verification
                </h3>
              </div>

              <BarChart3
                size={19}
              />
            </div>

            <div className="benchmark-bars">
              {benchmarkScenarios
                .map(
                  (
                    scenario,
                  ) => (
                    <BenchmarkBar
                      key={
                        scenario.id
                      }
                      label={
                        scenario.id
                      }
                      value={
                        scenario
                          .endToEndMs
                      }
                      maximum={
                        1400
                      }
                      unit="ms"
                    />
                  ),
                )}
            </div>
          </article>
        </div>
      </section>

      <section className="comparison-card research-comparison-card">
        <div>
          <span className="eyebrow">
            SECURITY PROPERTY
          </span>

          <h2>
            B4 → B5 same-holder equality
          </h2>

          <p>
            B4 contains the compound proof
            without the hidden same-holder
            equality relation. B5 adds that
            relation without disclosing the
            holder link secret.
          </p>
        </div>

        <div className="comparison-result">
          <span>
            Additional median proving time
          </span>

          <strong>
            +
            {equalityOverhead
              .toFixed(
                1,
              )}
            {" "}
            ms
          </strong>

          <small>
            B4 → B5 recorded benchmark
          </small>
        </div>
      </section>

      <section className="research-methodology">
        <div>
          <span className="eyebrow">
            METHODOLOGY
          </span>

          <h2>
            How the evaluation is interpreted
          </h2>
        </div>

        <div className="research-methodology-grid">
          <article>
            <strong>
              01
            </strong>

            <h3>
              Privacy
            </h3>

            <p>
              Compare disclosed attributes
              between full disclosure and
              privacy-preserving scenarios.
            </p>
          </article>

          <article>
            <strong>
              02
            </strong>

            <h3>
              Performance
            </h3>

            <p>
              Compare proving time,
              verification time, end-to-end
              latency, memory and wire size.
            </p>
          </article>

          <article>
            <strong>
              03
            </strong>

            <h3>
              Security
            </h3>

            <p>
              Treat request binding and
              same-holder binding as
              cryptographic security
              properties, not optional UI
              features.
            </p>
          </article>
        </div>
      </section>

      <section className="comparison-card research-b7-card">
        <div>
          <span className="eyebrow">
            MILESTONE 9
          </span>

          <h2>
            B5 vs B7
          </h2>

          <p>
            B7 is the optional revocation
            extension. The committed Milestone
            8 benchmark records B7 as not run,
            so this page does not invent B7
            performance numbers.
          </p>
        </div>

        <div className="comparison-placeholder">
          <span>
            B7 benchmark status
          </span>

          <strong>
            NOT RUN — OPTIONAL
          </strong>
        </div>
      </section>
    </PageShell>
  );
}