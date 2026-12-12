import axios from "axios";
import { API_V1_PREFIX, apiClient, unwrapApiResponse } from "@/services/api/client";
import { normalizeApiError } from "@/services/api/errors";
import type { ApiResponse, HealthResponse, PingData, ServiceInfo } from "@/types/api";

export async function getHealthLive(): Promise<HealthResponse> {
  const response = await apiClient.get<HealthResponse>("/health/live");
  return response.data;
}

export async function getHealthReady(): Promise<HealthResponse> {
  try {
    const response = await apiClient.get<HealthResponse>("/health/ready", {
      validateStatus: (status) => status === 200 || status === 503,
    });
    return response.data;
  } catch (error) {
    if (axios.isAxiosError(error)) {
      throw normalizeApiError(error);
    }
    throw error;
  }
}

export async function getServiceInfo(): Promise<ServiceInfo> {
  const response = await apiClient.get<ApiResponse<ServiceInfo>>(`${API_V1_PREFIX}/info`);
  return unwrapApiResponse(response.data);
}

export async function pingBackend(): Promise<PingData> {
  const response = await apiClient.get<ApiResponse<PingData>>(`${API_V1_PREFIX}/ping`);
  return unwrapApiResponse(response.data);
}
