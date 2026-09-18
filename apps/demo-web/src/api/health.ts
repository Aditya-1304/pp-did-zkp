import type {
  ServiceHealth,
  ServiceStatus,
} from "../types/health";

export type HealthServiceConfig = {
  name: string;
  description: string;
  baseUrl: string;
};

export const healthServices: HealthServiceConfig[] = [
  {
    name: "University Issuer",
    description:
      "Education credential issuer service.",
    baseUrl: "http://127.0.0.1:8101",
  },
  {
    name: "Employer Issuer",
    description:
      "Employment and income credential issuer service.",
    baseUrl: "http://127.0.0.1:8102",
  },
  {
    name: "Verifier",
    description:
      "Verification request and proof verification service.",
    baseUrl: "http://127.0.0.1:8200",
  },
];

function getStatusFromResponse(
  response: Response,
): ServiceStatus {
  if (response.ok) {
    return "ONLINE";
  }

  return "OFFLINE";
}

export async function checkServiceHealth(
  service: HealthServiceConfig,
): Promise<ServiceHealth> {
  const healthUrl = `${service.baseUrl}/health`;

  const startedAt = performance.now();

  try {
    const response = await fetch(
      healthUrl,
      {
        method: "GET",
        headers: {
          Accept: "application/json",
        },
        cache: "no-store",
      },
    );

    const responseTimeMs = Math.round(
      performance.now() - startedAt,
    );

    return {
      name: service.name,
      description: service.description,
      url: healthUrl,
      status: getStatusFromResponse(response),
      responseTimeMs,
    };
  } catch {
    return {
      name: service.name,
      description: service.description,
      url: healthUrl,
      status: "OFFLINE",
      responseTimeMs: null,
    };
  }
}

export async function checkAllServices(): Promise<
  ServiceHealth[]
> {
  return Promise.all(
    healthServices.map(
      (service) =>
        checkServiceHealth(service),
    ),
  );
}