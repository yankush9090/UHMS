import { LoadingSpinner } from "@/components/feedback/LoadingSpinner";

export interface AppLoadingScreenProps {
  message?: string;
}

export function AppLoadingScreen({
  message = "Initializing UHMS workspace...",
}: AppLoadingScreenProps) {
  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-surface-muted px-4">
      <div className="flex flex-col items-center gap-4 rounded-xl border border-border bg-surface px-8 py-7 shadow-card">
        <div className="flex h-11 w-11 items-center justify-center rounded-lg bg-primary-600 text-lg font-bold text-white">
          U
        </div>
        <LoadingSpinner label={message} size="lg" />
      </div>
    </div>
  );
}
