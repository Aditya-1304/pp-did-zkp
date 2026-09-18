import {
  Activity,
  CheckCircle2,
  Clock3,
  Laptop,
  RefreshCw,
  Server,
  ShieldAlert,
  XCircle,
} from "lucide-react";

import {
  useCallback,
  useEffect,
  useState,
} from "react";

import PageShell from "../components/PageShell";
import StatusBadge from "../components/StatusBadge";
import ErrorState from "../components/ErrorState";

import {
  checkAllServices,
} from "../api/health";

import type {
  ServiceHealth,
} from "../types/health";

const holderWallet = {
  name: "Holder Wallet",
  description:
    "Desktop Tauri application that stores credentials and performs local proof generation.",
};

export default function System() {
  const [services, setServices] =
    useState<ServiceHealth[]>([]);

  const [loading, setLoading] =
    useState(true);

  const [pageError, setPageError] =
    useState<string | null>(null);

  const [lastChecked, setLastChecked] =
    useState<Date | null>(null);

  const loadHealth = useCallback(
    async () => {
      setLoading(true);
      setPageError(null);

      try {
        const results =
          await checkAllServices();

        setServices(results);
        setLastChecked(new Date());
      } catch {
        setPageError(
          "Unable to complete the service health check. Please try again.",
        );
      } finally {
        setLoading(false);
      }
    },
    [],
  );

  useEffect(() => {
    void loadHealth();
  }, [loadHealth]);

  const onlineCount =
    services.filter(
      (service) =>
        service.status === "ONLINE",
    ).length;

  return (
    <PageShell
      eyebrow="SYSTEM"
      title="System status"
      description="Live service health for the PP-DID-ZKP demonstration environment."
    >
      <section className="system-banner">
        <div className="system-banner-icon">
          <Activity size={22} />
        </div>

        <div className="system-banner-content">
          <div className="system-banner-top">
            <div>
              <span className="eyebrow">
                LIVE STATUS
              </span>

              <h2>
                Demonstration services
              </h2>
            </div>

            <StatusBadge
              label={
                loading
                  ? "CHECKING"
                  : `${onlineCount}/${services.length} ONLINE`
              }
              tone={
                loading
                  ? "warning"
                  : onlineCount ===
                      services.length &&
                    services.length > 0
                    ? "success"
                    : "warning"
              }
            />
          </div>

          <p>
            This page checks the real
            <code> /health </code>
            endpoint of each backend service.
            No service state is simulated by
            the frontend.
          </p>

          <div className="system-refresh-row">
            <button
              type="button"
              className="secondary-button"
              onClick={() => {
                void loadHealth();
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
                ? "Checking services..."
                : "Refresh status"}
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

      {pageError && (
        <section className="section-block compact">
          <ErrorState
            title="Health check unavailable"
            message={pageError}
            onRetry={() => {
              void loadHealth();
            }}
            retryLabel="Retry Health Check"
          />
        </section>
      )}

      <section className="section-block compact">
        <div className="section-heading">
          <div>
            <span className="eyebrow">
              BACKEND SERVICES
            </span>

            <h2>
              Service health
            </h2>
          </div>

          <p>
            The status below is obtained from
            each service's actual health
            endpoint.
          </p>
        </div>

        <div className="service-grid">
          {loading && services.length === 0 ? (
            <LoadingServices />
          ) : (
            services.map((service) => (
              <ServiceCard
                key={service.name}
                service={service}
              />
            ))
          )}
        </div>
      </section>

      <section className="section-block compact">
        <div className="section-heading">
          <div>
            <span className="eyebrow">
              HOLDER
            </span>

            <h2>
              Holder wallet
            </h2>
          </div>

          <p>
            The holder wallet is a desktop
            Tauri application and is not
            represented by an HTTP health
            endpoint on this page.
          </p>
        </div>

        <article className="system-wallet-card">
          <div className="system-wallet-icon">
            <Laptop size={21} />
          </div>

          <div>
            <span className="eyebrow">
              DESKTOP APPLICATION
            </span>

            <h3>
              {holderWallet.name}
            </h3>

            <p>
              {holderWallet.description}
            </p>
          </div>

          <div className="system-wallet-status">
            <ShieldAlert size={16} />

            <span>
              Tauri / local wallet
            </span>
          </div>
        </article>
      </section>
    </PageShell>
  );
}

function ServiceCard({
  service,
}: {
  service: ServiceHealth;
}) {
  const isOnline =
    service.status === "ONLINE";

  const statusTone =
    service.status === "ONLINE"
      ? "success"
      : service.status === "STARTING"
        ? "warning"
        : "danger";

  return (
    <article className="service-card">
      <div className="service-card-top">
        <div className="service-icon">
          <Server size={19} />
        </div>

        <StatusBadge
          label={service.status}
          tone={statusTone}
        />
      </div>

      <h3>{service.name}</h3>

      <p>
        {service.description}
      </p>

      <code>
        {service.url}
      </code>

      <div className="service-response">
        {isOnline ? (
          <>
            <CheckCircle2 size={14} />

            <span>
              Health check successful
            </span>
          </>
        ) : (
          <>
            <XCircle size={14} />

            <span>
              Service unavailable
            </span>
          </>
        )}

        {service.responseTimeMs !== null && (
          <span className="response-time">
            <Clock3 size={13} />

            {service.responseTimeMs} ms
          </span>
        )}
      </div>
    </article>
  );
}

function LoadingServices() {
  return (
    <>
      {[1, 2, 3].map((item) => (
        <article
          className="service-card service-card-loading"
          key={item}
        >
          <div className="service-loading-icon" />

          <div className="service-loading-line large" />

          <div className="service-loading-line" />

          <div className="service-loading-line short" />

          <span>
            Checking service...
          </span>
        </article>
      ))}
    </>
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