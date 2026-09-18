import {
  CheckCircle2,
  ChevronDown,
  Clock3,
  Code2,
  ExternalLink,
  RefreshCw,
  Server,
  ShieldCheck,
} from "lucide-react";

import {
  useCallback,
  useEffect,
  useState,
} from "react";

import PageShell from "../components/PageShell";
import StatusBadge from "../components/StatusBadge";

import {
  extractCredentialDefinitionId,
  extractIssuerDid,
  fetchIssuerPublicData,
  type IssuerPublicData,
} from "../api/issuer";

export default function EmployerIssuer() {
  const [data, setData] =
    useState<IssuerPublicData | null>(
      null,
    );

  const [loading, setLoading] =
    useState(true);

  const [lastChecked, setLastChecked] =
    useState<Date | null>(null);

  const loadData = useCallback(
    async () => {
      setLoading(true);

      const result =
        await fetchIssuerPublicData(
          "Employer Issuer",
        );

      setData(result);
      setLastChecked(new Date());
      setLoading(false);
    },
    [],
  );

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const issuerDid =
    data !== null
      ? extractIssuerDid(data.did.data)
      : null;

  const credentialDefinitionId =
    data !== null
      ? extractCredentialDefinitionId(
          data.credentialDefinition.data,
        )
      : null;

  const overallOnline =
    data !== null &&
    data.health.state === "ONLINE" &&
    data.did.state === "ONLINE" &&
    data.credentialDefinition.state ===
      "ONLINE";

  return (
    <PageShell
      eyebrow="ISSUER"
      title="Employer issuer"
      description="Public issuer information for EmploymentIncomeCredentialV1."
    >
      <section className="issuer-hero">
        <div className="issuer-hero-icon">
          <ShieldCheck size={24} />
        </div>

        <div className="issuer-hero-content">
          <div className="issuer-hero-top">
            <div>
              <span className="eyebrow">
                EMPLOYMENT CREDENTIAL ISSUER
              </span>

              <h2>
                Employer Issuer
              </h2>
            </div>

            <StatusBadge
              label={
                loading
                  ? "CHECKING"
                  : overallOnline
                    ? "ONLINE"
                    : "PARTIAL / OFFLINE"
              }
              tone={
                loading
                  ? "warning"
                  : overallOnline
                    ? "success"
                    : "danger"
              }
            />
          </div>

          <p>
            This page reads public issuer
            metadata directly from the
            employer issuer service.
          </p>

          <div className="issuer-actions">
            <button
              type="button"
              className="secondary-button"
              onClick={() => {
                void loadData();
              }}
              disabled={loading}
            >
              <RefreshCw
                size={15}
                className={
                  loading
                    ? "refresh-spinning"
                    : ""
                }
              />

              {loading
                ? "Refreshing..."
                : "Refresh issuer data"}
            </button>

            {lastChecked && !loading && (
              <span className="last-checked">
                Last checked{" "}
                {formatTime(lastChecked)}
              </span>
            )}
          </div>
        </div>
      </section>

      <section className="section-block compact">
        <div className="section-heading">
          <div>
            <span className="eyebrow">
              PUBLIC INFORMATION
            </span>

            <h2>
              Issuer overview
            </h2>
          </div>

          <p>
            Only public issuer metadata is
            displayed here.
          </p>
        </div>

        <div className="issuer-info-grid">
          <InfoCard
            icon={<Server size={18} />}
            label="Service status"
            value={
              data?.health.state ===
              "ONLINE"
                ? "ONLINE"
                : loading
                  ? "CHECKING"
                  : "OFFLINE"
            }
            status={
              data?.health.state ===
              "ONLINE"
                ? "success"
                : loading
                  ? "warning"
                  : "danger"
            }
          />

          <InfoCard
            icon={
              <ShieldCheck size={18} />
            }
            label="Issuer DID"
            value={
              issuerDid ??
              "Not available"
            }
            mono
          />

          <InfoCard
            icon={<Code2 size={18} />}
            label="Credential profile"
            value="EmploymentIncomeCredentialV1"
          />

          <InfoCard
            icon={<CheckCircle2 size={18} />}
            label="Credential definition"
            value={
              data?.credentialDefinition
                .state === "ONLINE"
                ? credentialDefinitionId ??
                  "Available"
                : loading
                  ? "Checking..."
                  : "Not available"
            }
            mono={
              credentialDefinitionId !==
              null
            }
          />
        </div>
      </section>

      <section className="section-block compact">
        <div className="section-heading">
          <div>
            <span className="eyebrow">
              PUBLIC ENDPOINTS
            </span>

            <h2>
              Issuer endpoints
            </h2>
          </div>

          <p>
            These endpoints expose public
            issuer metadata only.
          </p>
        </div>

        <div className="issuer-endpoint-list">
          <EndpointRow
            label="Health"
            url={`${data?.baseUrl ?? "http://127.0.0.1:8102"}/health`}
            status={
              data?.health.state ??
              "LOADING"
            }
            responseTimeMs={
              data?.health
                .responseTimeMs ??
              null
            }
          />

          <EndpointRow
            label="DID document"
            url={`${data?.baseUrl ?? "http://127.0.0.1:8102"}/.well-known/did.json`}
            status={
              data?.did.state ??
              "LOADING"
            }
            responseTimeMs={
              data?.did
                .responseTimeMs ??
              null
            }
          />

          <EndpointRow
            label="Credential definition"
            url={`${data?.baseUrl ?? "http://127.0.0.1:8102"}/v1/credential-definition`}
            status={
              data?.credentialDefinition
                .state ??
              "LOADING"
            }
            responseTimeMs={
              data?.credentialDefinition
                .responseTimeMs ??
              null
            }
          />
        </div>
      </section>

      <section className="section-block compact">
        <div className="section-heading">
          <div>
            <span className="eyebrow">
              TECHNICAL DETAILS
            </span>

            <h2>
              Public JSON
            </h2>
          </div>

          <p>
            Expand a section to inspect the
            actual response returned by the
            issuer.
          </p>
        </div>

        <div className="issuer-json-stack">
          <JsonDisclosure
            title="DID Document"
            data={data?.did.data}
            available={
              data?.did.state ===
              "ONLINE"
            }
          />

          <JsonDisclosure
            title="Credential Definition"
            data={
              data?.credentialDefinition
                .data
            }
            available={
              data?.credentialDefinition
                .state ===
              "ONLINE"
            }
          />
        </div>
      </section>
    </PageShell>
  );
}

function InfoCard({
  icon,
  label,
  value,
  status,
  mono = false,
}: {
  icon: React.ReactNode;
  label: string;
  value: string;
  status?:
    | "success"
    | "warning"
    | "danger";
  mono?: boolean;
}) {
  return (
    <article className="issuer-info-card">
      <div className="issuer-info-icon">
        {icon}
      </div>

      <span className="eyebrow">
        {label}
      </span>

      {status ? (
        <StatusBadge
          label={value}
          tone={status}
        />
      ) : (
        <strong
          className={
            mono
              ? "issuer-value mono"
              : "issuer-value"
          }
        >
          {value}
        </strong>
      )}
    </article>
  );
}

function EndpointRow({
  label,
  url,
  status,
  responseTimeMs,
}: {
  label: string;
  url: string;
  status:
    | "LOADING"
    | "ONLINE"
    | "OFFLINE";
  responseTimeMs: number | null;
}) {
  return (
    <article className="issuer-endpoint-row">
      <div className="issuer-endpoint-main">
        <div className="issuer-endpoint-icon">
          <ExternalLink size={17} />
        </div>

        <div>
          <span className="eyebrow">
            {label}
          </span>

          <code>{url}</code>
        </div>
      </div>

      <div className="issuer-endpoint-status">
        <StatusBadge
          label={status}
          tone={
            status === "ONLINE"
              ? "success"
              : status === "LOADING"
                ? "warning"
                : "danger"
          }
        />

        {responseTimeMs !== null && (
          <span className="endpoint-time">
            <Clock3 size={13} />
            {responseTimeMs} ms
          </span>
        )}
      </div>
    </article>
  );
}

function JsonDisclosure({
  title,
  data,
  available,
}: {
  title: string;
  data: unknown;
  available: boolean;
}) {
  return (
    <details
      className="issuer-json-details"
      disabled={!available}
    >
      <summary>
        <span>
          <ChevronDown size={16} />
          <Code2 size={16} />
          {title}
        </span>

        <ChevronDown size={16} />
      </summary>

      {available ? (
        <pre>
          {JSON.stringify(
            data,
            null,
            2,
          )}
        </pre>
      ) : (
        <div className="issuer-json-empty">
          Public endpoint data is not
          currently available.
        </div>
      )}
    </details>
  );
}

function formatTime(
  date: Date,
): string {
  return date.toLocaleTimeString(
    undefined,
    {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    },
  );
}