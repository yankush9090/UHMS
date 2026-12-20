import { useEffect, type ReactElement } from "react";
import { AlertCircle, CheckCircle2, Info, TriangleAlert, X } from "lucide-react";
import { useUiStore, type ToastVariant } from "@/stores/uiStore";
import { cn } from "@/utils/cn";

const variantStyles: Record<ToastVariant, string> = {
  info: "border-primary-200 bg-white text-slate-900",
  success: "border-emerald-200 bg-white text-slate-900",
  warning: "border-amber-200 bg-white text-slate-900",
  error: "border-red-200 bg-white text-slate-900",
};

const variantIcons: Record<ToastVariant, ReactElement> = {
  info: <Info className="h-4 w-4 text-primary-600" aria-hidden="true" />,
  success: <CheckCircle2 className="h-4 w-4 text-emerald-600" aria-hidden="true" />,
  warning: <TriangleAlert className="h-4 w-4 text-amber-600" aria-hidden="true" />,
  error: <AlertCircle className="h-4 w-4 text-red-600" aria-hidden="true" />,
};

export function ToastContainer() {
  const toasts = useUiStore((s) => s.toasts);
  const dismissToast = useUiStore((s) => s.dismissToast);

  useEffect(() => {
    if (toasts.length === 0) return;
    const timers = toasts.map((toast) =>
      window.setTimeout(() => {
        dismissToast(toast.id);
      }, toast.durationMs ?? 5000)
    );
    return () => {
      timers.forEach((timer) => window.clearTimeout(timer));
    };
  }, [toasts, dismissToast]);

  if (toasts.length === 0) {
    return null;
  }

  return (
    <div
      aria-live="polite"
      className="fixed bottom-4 right-4 z-50 flex w-full max-w-sm flex-col gap-2 px-4 sm:px-0"
    >
      {toasts.map((toast) => (
        <div
          key={toast.id}
          role={toast.variant === "error" ? "alert" : "status"}
          className={cn(
            "flex items-start gap-3 rounded-lg border p-3.5 shadow-elevated",
            variantStyles[toast.variant]
          )}
        >
          <span className="mt-0.5 shrink-0">{variantIcons[toast.variant]}</span>
          <div className="min-w-0 flex-1">
            <p className="text-sm font-medium text-slate-900">{toast.title}</p>
            {toast.description && (
              <p className="mt-0.5 text-xs text-slate-600">{toast.description}</p>
            )}
          </div>
          <button
            type="button"
            onClick={() => dismissToast(toast.id)}
            aria-label="Dismiss notification"
            className="rounded p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-600"
          >
            <X className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>
      ))}
    </div>
  );
}
