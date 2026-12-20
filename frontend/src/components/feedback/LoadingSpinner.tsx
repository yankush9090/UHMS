import { Loader2 } from "lucide-react";
import { cn } from "@/utils/cn";

export interface LoadingSpinnerProps {
  label?: string;
  size?: "sm" | "md" | "lg";
  className?: string;
}

const sizeClasses = {
  sm: "h-4 w-4",
  md: "h-6 w-6",
  lg: "h-8 w-8",
};

export function LoadingSpinner({
  label = "Loading...",
  size = "md",
  className,
}: LoadingSpinnerProps) {
  return (
    <div
      role="status"
      aria-live="polite"
      className={cn("inline-flex items-center gap-2 text-sm text-slate-600", className)}
    >
      <Loader2 className={cn("animate-spin text-primary-600", sizeClasses[size])} aria-hidden="true" />
      <span>{label}</span>
    </div>
  );
}
