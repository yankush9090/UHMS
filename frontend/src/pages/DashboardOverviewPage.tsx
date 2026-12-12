import { Link } from "react-router-dom";
import { PageHeader } from "@/components/common";
import { Badge, buttonVariants, Card, CardContent, CardHeader, CardTitle, Table, type TableColumn } from "@/components/ui";
import { env } from "@/config/env";
import { APP_ROUTES } from "@/config/navigation";

interface FoundationLayerRow {
  layer: string;
  technology: string;
  status: "Ready" | "Reserved";
  notes: string;
}

const FOUNDATION_LAYERS: FoundationLayerRow[] = [
  {
    layer: "Routing & Layouts",
    technology: "React Router + Auth/Dashboard Shells",
    status: "Ready",
    notes: "Supports responsive sidebar, mobile drawer, breadcrumbs, and route guards.",
  },
  {
    layer: "Server State & HTTP",
    technology: "TanStack Query + Axios",
    status: "Ready",
    notes: "Aligned with FastAPI ApiResponse, ErrorDetail, and X-Correlation-ID contracts.",
  },
  {
    layer: "Client & Form State",
    technology: "Zustand + React Hook Form + Zod",
    status: "Ready",
    notes: "Separated UI state, in-memory auth context, and schema-validated forms.",
  },
  {
    layer: "Domain Modules",
    technology: "AUTH, TENANT, PATIENT, BILLING, ...",
    status: "Reserved",
    notes: "Implemented in dedicated feature branches after PRD 01.",
  },
];

const columns: TableColumn<FoundationLayerRow>[] = [
  { key: "layer", header: "Layer", render: (row) => <span className="font-medium">{row.layer}</span> },
  { key: "technology", header: "Stack", render: (row) => row.technology },
  {
    key: "status",
    header: "Status",
    render: (row) => (
      <Badge variant={row.status === "Ready" ? "success" : "neutral"}>{row.status}</Badge>
    ),
  },
  { key: "notes", header: "Scope Notes", render: (row) => row.notes, className: "whitespace-normal" },
];

export function DashboardOverviewPage() {
  return (
    <div className="space-y-6">
      <PageHeader
        title="Workspace Overview"
        description="Modular frontend foundation shell prepared for multi-hospital UHMS services."
        breadcrumbs={[{ label: "Home", path: APP_ROUTES.HOME }, { label: "Overview" }]}
        actions={
          <Link to={APP_ROUTES.SYSTEM_STATUS} className={buttonVariants({ size: "sm" })}>
            Inspect Backend Connectivity
          </Link>
        }
      />

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
        <Card>
          <CardHeader>
            <CardTitle>API Target</CardTitle>
          </CardHeader>
          <CardContent className="space-y-1 text-sm">
            <p className="font-mono text-xs text-slate-700 break-all">{env.VITE_API_BASE_URL}</p>
            <p className="text-xs text-slate-500">Configured via VITE_API_BASE_URL</p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Environment Mode</CardTitle>
          </CardHeader>
          <CardContent className="space-y-1 text-sm">
            <Badge variant="primary">{env.VITE_APP_ENV}</Badge>
            <p className="text-xs text-slate-500">Timeout: {env.VITE_API_TIMEOUT_MS} ms</p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle>Authentication Scope</CardTitle>
          </CardHeader>
          <CardContent className="space-y-1 text-sm">
            <Badge variant="neutral">Pending AUTH Branch</Badge>
            <p className="text-xs text-slate-500">In-memory bearer token hook ready</p>
          </CardContent>
        </Card>
      </div>

      <Table
        caption="Frontend foundation layers"
        columns={columns}
        data={FOUNDATION_LAYERS}
        rowKey={(row) => row.layer}
      />
    </div>
  );
}
