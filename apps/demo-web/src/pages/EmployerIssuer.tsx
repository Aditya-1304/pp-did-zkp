import {
  useCallback,
  useEffect,
  useState,
  type ReactNode,
} from "react";
import {
  CheckCircle2,
  ChevronDown,
  Code2,
  RefreshCw,
  Server,
  ShieldCheck,
  XCircle,
} from "lucide-react";

import PageShell from "../components/PageShell";
import StatusBadge from "../components/StatusBadge";
import ErrorState from "../components/ErrorState";
import {
  extractCredentialDefinitionId,
  extractIssuerDid,
  fetchIssuerPublicData,
} from "../api/issuer";
import type { IssuerPublicData } from "../api/issuer";

function JsonDisclosure({
  title,
  data,
  icon,
}: {
  title: string;
  data: unknown;
  icon: ReactNode;
}) {
  return (
    <details className="json-disclosure">
      <summary>
        <span>
          {icon}
          {title}
        </span>

        <ChevronDown size={16} />
      </summary>

      <pre>
        {JSON.stringify(data, null, 2)}
      </pre>
    </details>
  );
}

function EndpointStatus({
  label,
  url,
  state,
  responseTimeMs,
}: {
  label: string;
  url: string;
  state: "LOADING" | "ONLINE" | "OFFLINE";
  responseTimeMs: number | null;
}) {
  return (
    <div className="issuer-endpoint">
      <div className="issuer-endpoint-main">
        <div>
          <strong>{label}</strong>
          <code>{url}</code>
        </div>

        <StatusBadge
          label={
            state === "LOADING"
              ? "CHECKING"
              : state
          }
          tone={
            state === "ONLINE"
              ? "success"
              : state === "OFFLINE"
                ? "danger"
                : "neutral"
          }
        />
      </div>

      {responseTimeMs !== null && (
        <span className="endpoint-response-time">
          {responseTimeMs} ms
        </span>
      )}
    </div>
  );
}

export default function EmployerIssuer() {
  const [data, setData] = useState<IssuerPublicData | null>(null);
  const [loading, setLoading] = useState(true);

  const loadData = useCallback(async () => {
    setLoading(true);

    const result = await fetchIssuerPublicData(
      "Employer Issuer",
    );

    setData(result);
    setLoading(false);
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const issuerDid = data
    ? extractIssuerDid(data.did.data)
    : null;

  const credentialDefinitionId = data
    ? extractCredentialDefinitionId(
        data.credentialDefinition.data,
      )
    : null;

  return (
    <PageShell
      eyebrow="Issuer"
      title="Employer Issuer"
      description="Public information and credential-definition details for the employment and income credential issuer."
      actions={
        <button
          type="button"
          className="secondary-button"
          onClick={() => void loadData()}
          disabled={loading}
        >
          <RefreshCw
            size={16}
            className={
              loading
                ? "spin-icon"
                : undefined
            }
          />
          Refresh
        </button>
      }
    >
      <section className="issuer-hero">
        <div className="issuer-hero-icon">
          <Server size={28} />
        </div>

        <div>
          <div className="issuer-hero-title-row">
            <h2>Employment & Income Issuer</h2>

            {loading ? (
              <StatusBadge
                label="CHECKING"
                tone="neutral"
              />
            ) : (
              <StatusBadge
                label={
                  data?.health.state === "ONLINE"
                    ? "ONLINE"
                    : "OFFLINE"
                }
                tone={
                  data?.health.state === "ONLINE"
                    ? "success"
                    : "danger"
                }
              />
            )}
          </div>

          <p>
            Publishes the employer DID and the public
            credential definition used for employment
            and income credentials.
          </p>
        </div>
      </section>

      {!loading &&
        data?.health.state !== "ONLINE" && (
          <section className="section-block compact">
            <ErrorState
              title="Employer Issuer unavailable"
              message="The Employer Issuer service could not be reached. Public DID and credential-definition information cannot be loaded right now."
              onRetry={() => {
                void loadData();
              }}
              retryLabel="Retry"
              compact
            />
          </section>
        )}

      <section className="issuer-info-grid">
        <div className="issuer-info-card">
          <span className="issuer-card-label">
            Issuer DID
          </span>

          {loading ? (
            <div className="issuer-loading-line" />
          ) : issuerDid ? (
            <code className="issuer-value">
              {issuerDid}
            </code>
          ) : (
            <span className="issuer-unavailable">
              Unavailable
            </span>
          )}
        </div>

        <div className="issuer-info-card">
          <span className="issuer-card-label">
            Credential Profile
          </span>

          <strong>
            {data?.credentialProfile ??
              "EmploymentIncomeCredentialV1"}
          </strong>

          <span className="issuer-card-description">
            Employment and income credential
            schema/profile.
          </span>
        </div>

        <div className="issuer-info-card">
          <span className="issuer-card-label">
            Credential Definition
          </span>

          {loading ? (
            <div className="issuer-loading-line" />
          ) : credentialDefinitionId ? (
            <code className="issuer-value">
              {credentialDefinitionId}
            </code>
          ) : (
            <span className="issuer-unavailable">
              Unavailable
            </span>
          )}
        </div>
      </section>

      <section className="issuer-section">
        <div className="section-heading">
          <div>
            <span className="section-kicker">
              Public endpoints
            </span>

            <h3>Issuer service status</h3>
          </div>
        </div>

        <div className="issuer-endpoints">
          <EndpointStatus
            label="Health"
            url={
              data
                ? `${data.baseUrl}/health`
                : "http://127.0.0.1:8102/health"
            }
            state={
              loading
                ? "LOADING"
                : data?.health.state ?? "OFFLINE"
            }
            responseTimeMs={
              data?.health.responseTimeMs ?? null
            }
          />

          <EndpointStatus
            label="DID Document"
            url={
              data
                ? `${data.baseUrl}/.well-known/did.json`
                : "http://127.0.0.1:8102/.well-known/did.json"
            }
            state={
              loading
                ? "LOADING"
                : data?.did.state ?? "OFFLINE"
            }
            responseTimeMs={
              data?.did.responseTimeMs ?? null
            }
          />

          <EndpointStatus
            label="Credential Definition"
            url={
              data
                ? `${data.baseUrl}/v1/credential-definition`
                : "http://127.0.0.1:8102/v1/credential-definition"
            }
            state={
              loading
                ? "LOADING"
                : data?.credentialDefinition.state ??
                  "OFFLINE"
            }
            responseTimeMs={
              data?.credentialDefinition
                .responseTimeMs ?? null
            }
          />
        </div>
      </section>

      <section className="issuer-section">
        <div className="section-heading">
          <div>
            <span className="section-kicker">
              Public metadata
            </span>

            <h3>Published issuer information</h3>
          </div>
        </div>

        {loading ? (
          <div className="issuer-loading-panel">
            <div className="issuer-loading-line" />
            <div className="issuer-loading-line short" />
            <div className="issuer-loading-line" />
          </div>
        ) : data?.did.state === "ONLINE" ||
          data?.credentialDefinition.state ===
            "ONLINE" ? (
          <div className="json-disclosures">
            {data.did.state === "ONLINE" && (
              <JsonDisclosure
                title="DID Document"
                data={data.did.data}
                icon={<ShieldCheck size={16} />}
              />
            )}

            {data.credentialDefinition.state ===
              "ONLINE" && (
              <JsonDisclosure
                title="Credential Definition"
                data={
                  data.credentialDefinition.data
                }
                icon={<Code2 size={16} />}
              />
            )}
          </div>
        ) : (
          <div className="issuer-offline-panel">
            <XCircle size={20} />

            <div>
              <strong>
                Public issuer data unavailable
              </strong>

              <p>
                Start the Employer Issuer service
                and refresh this page to load the
                live DID and credential definition.
              </p>
            </div>
          </div>
        )}
      </section>

      <section className="privacy-note">
        <CheckCircle2 size={18} />

        <div>
          <strong>Public issuer information only</strong>

          <p>
            This page displays public service metadata.
            Private credentials, holder secrets and
            zero-knowledge proof material are not
            exposed to the browser.
          </p>
        </div>
      </section>
    </PageShell>
  );
}