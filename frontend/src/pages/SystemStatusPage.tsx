import { RefreshCw, Send } from "lucide-react";
import { PageHeader } from "@/components/common";
import { EmptyState, ErrorState, PageLoadingState } from "@/components/feedback";
import { Badge, Button, Card, CardContent, CardHeader, CardTitle, Table, type TableColumn } from "@/components/ui";
import { APP_ROUTES } from "@/config/navigation";
import {
  usePingMutation,
  useReadinessQuery,
  useServiceInfoQuery,
} from "@/hooks/useSystemStatus";
import { useUiStore } from "@/stores/uiStore";
import type { HealthDependencyStatus } from "@/types/api";

interface DependencyRow {
  name: string;
  status: string;
  required: boolean;
  latencyMs: number | null;
  detail: string;
}

const dependencyColumns: TableColumn<DependencyRow>[] = [
  { key: "name", header: "Dependency", render: (row) => <span className="font-mono">{row.name}</span> },
  {
    key: "status",
    header: "Status",
    render: (row) => (
      <Badge
        variant={
          row.status === "healthy"
            ? "success"
            : row.status === "disabled"
              ? "neutral"
              : "danger"
        }
      >
        {row.status}
      </Badge>
    ),
  },
  {
    key: "required",
    header: "Required",
    render: (row) => (row.required ? "Yes" : "No"),
  },
  {
    key: "latency",
    header: "Latency",
    render: (row) => (row.latencyMs !== null ? `${row.latencyMs} ms` : "—"),
  },
  {
    key: "detail",
    header: "Detail",
    render: (row) => row.detail || "—",
    className: "whitespace-normal",
  },
];

export function SystemStatusPage() {
  const infoQuery = useServiceInfoQuery();
  const readinessQuery = useReadinessQuery();
  const pingMutation = usePingMutation();
  const addToast = useUiStore((s) => s.addToast);

  const handleRefresh = () => {
    void infoQuery.refetch();
    void readinessQuery.refetch();
  };

  const handlePing = async () => {
    try {
      const data = await pingMutation.mutateAsync();
      addToast({
        title: "Backend Ping Succeeded",
        description: `Service "${data.service}" responded (${data.status}).`,
        variant: "success",
      });
    } catch (err) {
      addToast({
        title: "Backend Ping Failed",
        description: err instanceof Error ? err.message : "Request failed.",
        variant: "error",
      });
    }
  };

  const dependencyRows: DependencyRow[] = readinessQuery.data
    ? Object.entries(readinessQuery.data.dependencies).map(
        ([name, dep]: [string, HealthDependencyStatus]) => ({
          name,
          status: dep.status,
          required: dep.required,
          latencyMs: dep.latency_ms ?? null,
          detail: dep.detail ?? "",
        })
      )
    : [];

  return (
    <div className="space-y-6">
      <PageHeader
        title="System Connectivity"
        description="Live verification against FastAPI BASE endpoints (/api/v1/info, /api/v1/ping, /health/ready)."
        breadcrumbs={[
          { label: "Overview", path: APP_ROUTES.DASHBOARD },
          { label: "System Connectivity" },
        ]}
        actions={
          <>
            <Button
              variant="outline"
              size="sm"
              onClick={handleRefresh}
              leftIcon={<RefreshCw className="h-4 w-4" />}
            >
              Refresh
            </Button>
            <Button
              size="sm"
              loading={pingMutation.isPending}
              onClick={handlePing}
              leftIcon={<Send className="h-4 w-4" />}
            >
              Ping Backend
            </Button>
          </>
        }
      />

      {infoQuery.isLoading ? (
        <PageLoadingState message="Fetching backend service metadata..." />
      ) : infoQuery.isError ? (
        <ErrorState error={infoQuery.error} onRetry={() => void infoQuery.refetch()} />
      ) : infoQuery.data ? (
        <Card>
          <CardHeader>
            <CardTitle>Backend Service Info (/api/v1/info)</CardTitle>
          </CardHeader>
          <CardContent className="grid gap-4 sm:grid-cols-4 text-sm">
            <div>
              <p className="text-xs text-slate-500">Service</p>
              <p className="font-medium text-slate-900">{infoQuery.data.name}</p>
            </div>
            <div>
              <p className="text-xs text-slate-500">Version</p>
              <p className="font-medium text-slate-900">{infoQuery.data.version}</p>
            </div>
            <div>
              <p className="text-xs text-slate-500">Environment</p>
              <Badge variant="primary">{infoQuery.data.environment}</Badge>
            </div>
            <div>
              <p className="text-xs text-slate-500">API Version</p>
              <p className="font-mono text-slate-900">{infoQuery.data.api_version}</p>
            </div>
          </CardContent>
        </Card>
      ) : null}

      {readinessQuery.isLoading ? (
        <PageLoadingState message="Checking backend readiness (/health/ready)..." />
      ) : readinessQuery.isError ? (
        <ErrorState error={readinessQuery.error} onRetry={() => void readinessQuery.refetch()} />
      ) : dependencyRows.length === 0 ? (
        <EmptyState
          title="No Backing Dependencies Reported"
          description="The connected service reported an empty dependency map."
        />
      ) : (
        <Table
          caption="Backend readiness dependencies"
          columns={dependencyColumns}
          data={dependencyRows}
          rowKey={(row) => row.name}
        />
      )}
    </div>
  );
}
