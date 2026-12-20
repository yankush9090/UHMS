import { useState } from "react";
import { PageHeader } from "@/components/common";
import { EmptyState, LoadingSpinner } from "@/components/feedback";
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  Dialog,
  Dropdown,
  Tabs,
} from "@/components/ui";
import { APP_ROUTES } from "@/config/navigation";
import { useUiStore } from "@/stores/uiStore";

export function DesignSystemPage() {
  const [dialogOpen, setDialogOpen] = useState(false);
  const addToast = useUiStore((s) => s.addToast);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Design System Primitives"
        description="Reusable enterprise healthcare UI components and feedback states."
        breadcrumbs={[
          { label: "Overview", path: APP_ROUTES.DASHBOARD },
          { label: "Design System" },
        ]}
      />

      <Tabs
        items={[
          {
            id: "actions",
            label: "Buttons, Badges & Overlays",
            content: (
              <div className="grid gap-6 lg:grid-cols-2">
                <Card>
                  <CardHeader>
                    <CardTitle>Buttons & Badges</CardTitle>
                  </CardHeader>
                  <CardContent className="space-y-4">
                    <div className="flex flex-wrap gap-2">
                      <Button variant="primary">Primary</Button>
                      <Button variant="secondary">Secondary</Button>
                      <Button variant="outline">Outline</Button>
                      <Button variant="ghost">Ghost</Button>
                      <Button variant="danger">Danger</Button>
                      <Button loading>Saving</Button>
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <Badge variant="neutral">Neutral</Badge>
                      <Badge variant="primary">Primary</Badge>
                      <Badge variant="secondary">Secondary</Badge>
                      <Badge variant="success">Healthy</Badge>
                      <Badge variant="warning">Attention</Badge>
                      <Badge variant="danger">Error</Badge>
                    </div>
                  </CardContent>
                </Card>

                <Card>
                  <CardHeader>
                    <CardTitle>Dialogs, Dropdowns & Toasts</CardTitle>
                  </CardHeader>
                  <CardContent className="flex flex-wrap items-center gap-3">
                    <Button onClick={() => setDialogOpen(true)}>Open Dialog</Button>
                    <Button
                      variant="outline"
                      onClick={() =>
                        addToast({
                          title: "Foundation Toast",
                          description: "Consistent status notifications across modules.",
                          variant: "info",
                        })
                      }
                    >
                      Trigger Toast
                    </Button>
                    <Dropdown
                      label="Actions"
                      items={[
                        {
                          id: "refresh",
                          label: "Trigger Info Toast",
                          onSelect: () =>
                            addToast({ title: "Dropdown action selected", variant: "success" }),
                        },
                        { id: "disabled", label: "Disabled Option", disabled: true },
                      ]}
                    />
                  </CardContent>
                </Card>
              </div>
            ),
          },
          {
            id: "states",
            label: "Feedback & Empty States",
            content: (
              <div className="grid gap-6 lg:grid-cols-2">
                <Card>
                  <CardHeader>
                    <CardTitle>Loading Indicator</CardTitle>
                  </CardHeader>
                  <CardContent>
                    <LoadingSpinner label="Synchronizing configuration..." />
                  </CardContent>
                </Card>
                <EmptyState
                  title="No Items Configured"
                  description="Reusable empty state pattern for tables and search results."
                />
              </div>
            ),
          },
        ]}
      />

      <Dialog
        open={dialogOpen}
        onClose={() => setDialogOpen(false)}
        title="Accessible Modal Dialog"
        description="Supports Escape key dismissal, backdrop click, and ARIA dialog attributes."
        footer={
          <>
            <Button variant="outline" onClick={() => setDialogOpen(false)}>
              Cancel
            </Button>
            <Button onClick={() => setDialogOpen(false)}>Confirm</Button>
          </>
        }
      >
        <p className="text-sm text-slate-600">
          Dialogs are standardized across UHMS modules for confirmations and focused workflows.
        </p>
      </Dialog>
    </div>
  );
}
