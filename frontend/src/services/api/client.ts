import axios, { type AxiosInstance, type InternalAxiosRequestConfig } from "axios";
import { env } from "@/config/env";
import { useAuthContextStore } from "@/stores/authContextStore";
import type { ApiResponse } from "@/types/api";
import { generateCorrelationId } from "@/utils/correlation";
import { ApiClientError, normalizeApiError } from "@/services/api/errors";

export const API_V1_PREFIX = "/api/v1";

interface CorrelatedRequestConfig extends InternalAxiosRequestConfig {
  correlationId?: string;
}

export function createApiClient(
  baseURL: string = env.VITE_API_BASE_URL,
  timeoutMs: number = env.VITE_API_TIMEOUT_MS
): AxiosInstance {
  const instance = axios.create({
    baseURL,
    timeout: timeoutMs,
    headers: {
      Accept: "application/json",
      "Content-Type": "application/json",
    },
  });

  instance.interceptors.request.use((config: CorrelatedRequestConfig) => {
    const existingId = config.headers.get("X-Correlation-ID");
    const correlationId =
      typeof existingId === "string" && existingId.trim().length > 0
        ? existingId
        : generateCorrelationId();

    config.correlationId = correlationId;
    config.headers.set("X-Correlation-ID", correlationId);

    const token = useAuthContextStore.getState().accessToken;
    if (token) {
      config.headers.set("Authorization", `Bearer ${token}`);
    }

    return config;
  });

  instance.interceptors.response.use(
    (response) => response,
    (error) => {
      const config = (error?.config ?? {}) as CorrelatedRequestConfig;
      return Promise.reject(normalizeApiError(error, config.correlationId));
    }
  );

  return instance;
}

export const apiClient = createApiClient();

export function unwrapApiResponse<T>(payload: ApiResponse<T>): T {
  if (!payload.success || payload.data === null) {
    throw new ApiClientError({
      message: payload.error?.message || payload.message || "Invalid API response.",
      kind: "api",
      code: payload.error?.code || "INVALID_RESPONSE",
      correlationId: payload.correlation_id,
      details: payload.error?.details,
    });
  }
  return payload.data;
}
