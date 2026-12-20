import { LoadingSpinner } from "@/components/feedback/LoadingSpinner";

export interface PageLoadingStateProps {
  message?: string;
}

export function PageLoadingState({
  message = "Loading module content...",
}: PageLoadingStateProps) {
  return (
    <div className="flex min-h-[260px] flex-col items-center justify-center rounded-lg border border-border bg-surface p-8">
      <LoadingSpinner label={message} size="md" />
    </div>
  );
}
