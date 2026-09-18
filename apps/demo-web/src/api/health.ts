import {
  createNetworkError,
  getUserFriendlyError,
} from "./errors";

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
    baseUrl: "/api/university",
  },
  {
    name: "Employer Issuer",
    description:
      "Employment and income credential issuer service.",
    baseUrl: "/api/employer",
  },
  {
    name: "Verifier",
    description:
      "Verification request and proof verification service.",
    baseUrl: "/api/verifier",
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
  try {
    return await Promise.all(
      healthServices.map(
        (service) =>
          checkServiceHealth(service),
      ),
    );
  } catch (error) {
    const message = getUserFriendlyError(
      error,
      createNetworkError().message,
    );

    throw new Error(message);
  }
}