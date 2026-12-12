import { AlertTriangle, RefreshCw, WifiOff } from "lucide-react";
import { Button } from "@/components/ui/Button";
import { ApiClientError } from "@/services/api/errors";

export interface ErrorStateProps {
  error: unknown;
  title?: string;
  onRetry?: () => void;
}

export function ErrorState({ error, title, onRetry }: ErrorStateProps) {
  const isApiError = error instanceof ApiClientError;
  const isNetwork = isApiError && error.isNetworkOrTimeout;

  const heading =
    title ?? (isNetwork ? "Backend Service Unavailable" : "Unable to Complete Request");
  const message = isApiError
    ? error.message
    : error instanceof Error
      ? error.message
      : "An unexpected error occurred.";

  return (
    <div
      role="alert"
      className="rounded-lg border border-red-200 bg-red-50/70 p-5 text-slate-900"
    >
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="flex items-start gap-3">
          <div className="mt-0.5 rounded-md bg-red-100 p-2 text-red-700">
            {isNetwork ? (
              <WifiOff className="h-5 w-5" aria-hidden="true" />
            ) : (
              <AlertTriangle className="h-5 w-5" aria-hidden="true" />
            )}
          </div>
          <div className="space-y-1">
            <h3 className="text-sm font-semibold text-red-900">{heading}</h3>
            <p className="text-sm text-red-800">{message}</p>
            {isApiError && (
              <p className="text-xs text-red-700">
                Code: <span className="font-mono">{error.code}</span>
                {error.correlationId && (
                  <>
                    {" · "}Correlation ID:{" "}
                    <span className="font-mono">{error.correlationId}</span>
                  </>
                )}
              </p>
            )}
          </div>
        </div>
        {onRetry && (
          <Button
            variant="outline"
            size="sm"
            onClick={onRetry}
            leftIcon={<RefreshCw className="h-3.5 w-3.5" />}
          >
            Retry
          </Button>
        )}
      </div>
    </div>
  );
}
