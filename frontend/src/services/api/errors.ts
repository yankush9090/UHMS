import axios from "axios";
import type { ApiResponse } from "@/types/api";

export type ApiErrorKind = "network" | "timeout" | "http" | "api" | "unknown";

export class ApiClientError extends Error {
  readonly kind: ApiErrorKind;
  readonly code: string;
  readonly statusCode: number | null;
  readonly correlationId: string | null;
  readonly details: unknown;

  constructor(params: {
    message: string;
    kind: ApiErrorKind;
    code: string;
    statusCode?: number | null;
    correlationId?: string | null;
    details?: unknown;
  }) {
    super(params.message);
    this.name = "ApiClientError";
    this.kind = params.kind;
    this.code = params.code;
    this.statusCode = params.statusCode ?? null;
    this.correlationId = params.correlationId ?? null;
    this.details = params.details;
  }

  get isNetworkOrTimeout(): boolean {
    return this.kind === "network" || this.kind === "timeout";
  }
}

function isApiErrorPayload(data: unknown): data is ApiResponse<unknown> {
  return (
    typeof data === "object" &&
    data !== null &&
    "success" in data &&
    "error" in data
  );
}

export function normalizeApiError(
  error: unknown,
  fallbackCorrelationId?: string
): ApiClientError {
  if (error instanceof ApiClientError) {
    return error;
  }

  if (axios.isAxiosError(error)) {
    const headerCorrelationId =
      (error.response?.headers?.["x-correlation-id"] as string | undefined) ??
      fallbackCorrelationId ??
      null;

    if (error.code === "ECONNABORTED" || error.message.toLowerCase().includes("timeout")) {
      return new ApiClientError({
        message: "The request timed out while waiting for the server.",
        kind: "timeout",
        code: "REQUEST_TIMEOUT",
        statusCode: error.response?.status ?? null,
        correlationId: headerCorrelationId,
      });
    }

    if (!error.response) {
      return new ApiClientError({
        message: "Unable to reach the UHMS backend service. Check your network or server status.",
        kind: "network",
        code: "NETWORK_ERROR",
        statusCode: null,
        correlationId: headerCorrelationId,
      });
    }

    const { status, data } = error.response;
    if (isApiErrorPayload(data) && data.error) {
      return new ApiClientError({
        message: data.error.message || data.message || "Request failed.",
        kind: "api",
        code: data.error.code || `HTTP_${status}`,
        statusCode: status,
        correlationId: data.correlation_id ?? headerCorrelationId,
        details: data.error.details,
      });
    }

    return new ApiClientError({
      message: `Request failed with status ${status}.`,
      kind: "http",
      code: `HTTP_${status}`,
      statusCode: status,
      correlationId: headerCorrelationId,
      details: data,
    });
  }

  if (error instanceof Error) {
    return new ApiClientError({
      message: error.message || "An unexpected client error occurred.",
      kind: "unknown",
      code: "CLIENT_ERROR",
      correlationId: fallbackCorrelationId ?? null,
    });
  }

  return new ApiClientError({
    message: "An unexpected error occurred.",
    kind: "unknown",
    code: "UNKNOWN_ERROR",
    correlationId: fallbackCorrelationId ?? null,
  });
}
