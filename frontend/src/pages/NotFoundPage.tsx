import { FileQuestion } from "lucide-react";
import { Link } from "react-router-dom";
import { buttonVariants } from "@/components/ui";
import { APP_ROUTES } from "@/config/navigation";

export function NotFoundPage() {
  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-surface-muted px-4 text-center">
      <div className="max-w-md space-y-4 rounded-xl border border-border bg-surface p-8 shadow-card">
        <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-slate-100 text-slate-600">
          <FileQuestion className="h-6 w-6" aria-hidden="true" />
        </div>
        <p className="text-xs font-semibold uppercase tracking-wider text-primary-600">404</p>
        <h1 className="text-xl font-semibold text-slate-900">Page Not Found</h1>
        <p className="text-sm text-slate-600">
          The requested route does not exist or belongs to a module not yet enabled.
        </p>
        <div className="flex justify-center gap-2 pt-2">
          <Link to={APP_ROUTES.DASHBOARD} className={buttonVariants({ size: "sm" })}>
            Go to Workspace
          </Link>
          <Link
            to={APP_ROUTES.HOME}
            className={buttonVariants({ variant: "outline", size: "sm" })}
          >
            Home
          </Link>
        </div>
      </div>
    </div>
  );
}
