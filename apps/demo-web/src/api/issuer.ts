import {
  createApiError,
  createInvalidResponseError,
  createNetworkError,
} from "./errors";

export type IssuerRole =
  | "University Issuer"
  | "Employer Issuer";

export type IssuerEndpointState =
  | "LOADING"
  | "ONLINE"
  | "OFFLINE";

export type IssuerServiceConfig = {
  role: IssuerRole;
  description: string;
  baseUrl: string;
  credentialProfile: string;
};

export type IssuerPublicData = {
  role: IssuerRole;
  description: string;
  baseUrl: string;
  credentialProfile: string;

  health: {
    state: IssuerEndpointState;
    responseTimeMs: number | null;
    data: unknown | null;
  };

  did: {
    state: IssuerEndpointState;
    responseTimeMs: number | null;
    data: unknown | null;
  };

  credentialDefinition: {
    state: IssuerEndpointState;
    responseTimeMs: number | null;
    data: unknown | null;
  };
};

export const issuerServices: Record<
  IssuerRole,
  IssuerServiceConfig
> = {
  "University Issuer": {
    role: "University Issuer",
    description:
      "Public information for the education credential issuer.",
    baseUrl: "/api/university",
    credentialProfile:
      "EducationCredentialV1",
  },

  "Employer Issuer": {
    role: "Employer Issuer",
    description:
      "Public information for the employment and income credential issuer.",
    baseUrl: "/api/employer",
    credentialProfile:
      "EmploymentIncomeCredentialV1",
  },
};

async function fetchJson(
  url: string,
): Promise<{
  state: IssuerEndpointState;
  responseTimeMs: number | null;
  data: unknown | null;
}> {
  const startedAt = performance.now();

  try {
    const response = await fetch(url, {
      method: "GET",
      headers: {
        Accept: "application/json",
      },
      cache: "no-store",
    });

    const responseTimeMs = Math.round(
      performance.now() - startedAt,
    );

    if (!response.ok) {
      throw createApiError(
        response.status,
        response.statusText,
      );
    }

    let data: unknown;

    try {
      data = await response.json();
    } catch {
      throw createInvalidResponseError();
    }

    return {
      state: "ONLINE",
      responseTimeMs,
      data,
    };
  } catch (error) {
    const apiError =
      error instanceof Error
        ? error
        : createNetworkError();

    return {
      state: "OFFLINE",
      responseTimeMs:
        error instanceof Error
          ? Math.round(
              performance.now() - startedAt,
            )
          : null,
      data: null,
    };
  }
}

export async function fetchIssuerPublicData(
  role: IssuerRole,
): Promise<IssuerPublicData> {
  const service = issuerServices[role];

  const healthUrl =
    `${service.baseUrl}/health`;

  const didUrl =
    `${service.baseUrl}/.well-known/did.json`;

  const credentialDefinitionUrl =
    `${service.baseUrl}/v1/credential-definition`;

  const [
    health,
    did,
    credentialDefinition,
  ] = await Promise.all([
    fetchJson(healthUrl),
    fetchJson(didUrl),
    fetchJson(credentialDefinitionUrl),
  ]);

  return {
    role: service.role,
    description: service.description,
    baseUrl: service.baseUrl,
    credentialProfile:
      service.credentialProfile,

    health,
    did,
    credentialDefinition,
  };
}

export function extractIssuerDid(
  didDocument: unknown,
): string | null {
  if (
    typeof didDocument !== "object" ||
    didDocument === null
  ) {
    return null;
  }

  const document =
    didDocument as Record<
      string,
      unknown
    >;

  if (
    typeof document.id === "string"
  ) {
    return document.id;
  }

  if (
    typeof document.did === "string"
  ) {
    return document.did;
  }

  return null;
}

export function extractCredentialDefinitionId(
  credentialDefinition: unknown,
): string | null {
  if (
    typeof credentialDefinition !==
      "object" ||
    credentialDefinition === null
  ) {
    return null;
  }

  const definition =
    credentialDefinition as Record<
      string,
      unknown
    >;

  const possibleFields = [
    "id",
    "credential_definition_id",
    "credentialDefinitionId",
  ];

  for (const field of possibleFields) {
    if (
      typeof definition[field] ===
      "string"
    ) {
      return definition[field] as string;
    }
  }

  return null;
}