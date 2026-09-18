export type ServiceStatus =
  | "ONLINE"
  | "OFFLINE"
  | "STARTING";

export type ServiceHealth = {
  name: string;
  description: string;
  url: string;
  status: ServiceStatus;
  responseTimeMs: number | null;
};