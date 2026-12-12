import { useMutation, useQuery } from "@tanstack/react-query";
import {
  getHealthReady,
  getServiceInfo,
  pingBackend,
} from "@/services/endpoints/system";

export const systemQueryKeys = {
  serviceInfo: ["system", "service-info"] as const,
  readiness: ["system", "readiness"] as const,
};

export function useServiceInfoQuery() {
  return useQuery({
    queryKey: systemQueryKeys.serviceInfo,
    queryFn: getServiceInfo,
    retry: 1,
    staleTime: 60_000,
  });
}

export function useReadinessQuery() {
  return useQuery({
    queryKey: systemQueryKeys.readiness,
    queryFn: getHealthReady,
    retry: 0,
    staleTime: 30_000,
  });
}

export function usePingMutation() {
  return useMutation({
    mutationFn: pingBackend,
  });
}
