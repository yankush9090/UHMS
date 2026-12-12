import { Lock } from "lucide-react";
import { Link } from "react-router-dom";
import { Badge, buttonVariants } from "@/components/ui";
import { APP_ROUTES } from "@/config/navigation";

export function AuthPlaceholderPage() {
  return (
    <div className="space-y-5 text-center">
      <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-primary-50 text-primary-700">
        <Lock className="h-5 w-5" aria-hidden="true" />
      </div>
      <div className="space-y-2">
        <Badge variant="neutral">AUTH Module Pending</Badge>
        <h1 className="text-xl font-semibold text-slate-900">Authentication Route Ready</h1>
        <p className="text-sm text-slate-600">
          This route group and layout are reserved for the dedicated{" "}
          <span className="font-medium text-slate-800">AUTH</span> microservice branch. No dummy
          login or hardcoded credentials exist in the frontend foundation.
        </p>
      </div>
      <div className="flex flex-col gap-2 sm:flex-row sm:justify-center">
        <Link
          to={APP_ROUTES.DASHBOARD}
          className={buttonVariants({ className: "w-full sm:w-auto" })}
        >
          Return to Workspace
        </Link>
        <Link
          to={APP_ROUTES.HOME}
          className={buttonVariants({ variant: "outline", className: "w-full sm:w-auto" })}
        >
          Public Home
        </Link>
      </div>
    </div>
  );
}
