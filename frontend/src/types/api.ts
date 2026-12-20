/** Contracts aligned with backend/shared/schemas.py and backend/common/health.py */

export interface ResponseMeta {
  timestamp: string;
  service: string;
  version: string;
}

export interface ErrorDetail {
  code: string;
  message: string;
  details?: unknown;
}

export interface ApiResponse<T> {
  success: boolean;
  message: string;
  data: T | null;
  error: ErrorDetail | null;
  correlation_id: string | null;
  meta: ResponseMeta | null;
}

export interface ServiceInfo {
  name: string;
  version: string;
  environment: string;
  api_version: string;
}

export interface PingData {
  status: string;
  service: string;
  schema_name: string;
}

export interface HealthDependencyStatus {
  status: string;
  required: boolean;
  latency_ms?: number | null;
  detail?: string | null;
}

export interface HealthResponse {
  status: string;
  service: string;
  version: string;
  environment: string;
  timestamp: string;
  dependencies: Record<string, HealthDependencyStatus>;
}
