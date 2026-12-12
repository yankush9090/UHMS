import { PageHeader } from "@/components/common";
import { APP_ROUTES } from "@/config/navigation";
import { PreferencesForm } from "@/features/preferences/PreferencesForm";

export function PreferencesPage() {
  return (
    <div className="space-y-6">
      <PageHeader
        title="Client Preferences"
        description="Reference implementation for React Hook Form + Zod validation and accessible inputs."
        breadcrumbs={[
          { label: "Overview", path: APP_ROUTES.DASHBOARD },
          { label: "Client Preferences" },
        ]}
      />
      <div className="max-w-2xl">
        <PreferencesForm />
      </div>
    </div>
  );
}
