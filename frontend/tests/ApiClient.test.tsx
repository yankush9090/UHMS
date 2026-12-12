import type { AxiosAdapter, InternalAxiosRequestConfig } from "axios";
import { describe, expect, it } from "vitest";
import { parseEnv } from "@/config/env";
import { createApiClient, unwrapApiResponse } from "@/services/api/client";
import { ApiClientError } from "@/services/api/errors";
import { useAuthContextStore } from "@/stores/authContextStore";
import type { ApiResponse } from "@/types/api";

describe("API Client and Environment Configuration", () => {
  it("validates VITE_API_BASE_URL and rejects invalid URLs", () => {
    const parsed = parseEnv({
      VITE_API_BASE_URL: "http://localhost:8000/",
      VITE_API_TIMEOUT_MS: "10000",
    });
    expect(parsed.VITE_API_BASE_URL).toBe("http://localhost:8000");
    expect(parsed.VITE_API_TIMEOUT_MS).toBe(10_000);

    expect(() =>
      parseEnv({
        VITE_API_BASE_URL: "not-a-url",
      })
    ).toThrow(/Invalid frontend environment configuration/);
  });

  it("attaches X-Correlation-ID and optional Bearer token only when present", async () => {
    let capturedCorrelationId: unknown;
    let capturedAuth: unknown;
    const mockAdapter: AxiosAdapter = async (config: InternalAxiosRequestConfig) => {
      capturedCorrelationId = config.headers.get("X-Correlation-ID");
      capturedAuth = config.headers.get("Authorization");
      return {
        data: { success: true, message: "OK", data: { ok: true }, error: null, correlation_id: "c1", meta: null },
        status: 200,
        statusText: "OK",
        headers: {},
        config,
      };
    };

    const client = createApiClient("http://localhost:8000", 5000);
    client.defaults.adapter = mockAdapter;

    await client.get("/api/v1/info");
    expect(capturedCorrelationId).toBeTruthy();
    expect(capturedAuth).toBeUndefined();

    useAuthContextStore.getState().setAccessToken("mem-token-123");
    await client.get("/api/v1/info");
    expect(capturedAuth).toBe("Bearer mem-token-123");
  });

  it("normalizes backend ApiResponse errors into ApiClientError", async () => {
    const client = createApiClient("http://localhost:8000", 5000);
    client.defaults.adapter = async (config) => {
      const errorPayload: ApiResponse<null> = {
        success: false,
        message: "Database unavailable",
        data: null,
        error: { code: "DATABASE_ERROR", message: "Database unavailable" },
        correlation_id: "corr-db-1",
        meta: null,
      };
      return Promise.reject({
        isAxiosError: true,
        config,
        message: "Request failed with status code 503",
        response: {
          status: 503,
          data: errorPayload,
          headers: { "x-correlation-id": "corr-db-1" },
        },
      });
    };

    await expect(client.get("/api/v1/info")).rejects.toMatchObject({
      name: "ApiClientError",
      kind: "api",
      code: "DATABASE_ERROR",
      statusCode: 503,
      correlationId: "corr-db-1",
    });
  });

  it("unwraps valid ApiResponse and throws on failure payload", () => {
    const ok = unwrapApiResponse({
      success: true,
      message: "OK",
      data: { name: "base" },
      error: null,
      correlation_id: "c1",
      meta: null,
    });
    expect(ok).toEqual({ name: "base" });

    expect(() =>
      unwrapApiResponse({
        success: false,
        message: "Validation error",
        data: null,
        error: { code: "VALIDATION_ERROR", message: "Bad field" },
        correlation_id: "c2",
        meta: null,
      })
    ).toThrow(ApiClientError);
  });
});
