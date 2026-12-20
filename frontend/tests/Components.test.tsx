import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { EmptyState, ErrorState } from "@/components/feedback";
import {
  Badge,
  Button,
  Dialog,
  Dropdown,
  Input,
  Table,
  Tabs,
} from "@/components/ui";
import { ApiClientError } from "@/services/api/errors";

describe("Design System UI & Feedback Components", () => {
  it("renders Button states and handles clicks", async () => {
    const user = userEvent.setup();
    const onClick = vi.fn();
    render(<Button onClick={onClick}>Save</Button>);

    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(onClick).toHaveBeenCalledTimes(1);

    render(<Button loading>Saving</Button>);
    expect(screen.getByRole("button", { name: "Saving" })).toBeDisabled();
  });

  it("associates Input label and error alert properly", () => {
    render(<Input label="Facility Code" error="Facility code is required." required />);
    const input = screen.getByLabelText(/Facility Code/i);
    expect(input).toHaveAttribute("aria-invalid", "true");
    expect(screen.getByRole("alert")).toHaveTextContent("Facility code is required.");
  });

  it("renders Table rows and empty state", () => {
    interface Row {
      id: string;
      name: string;
    }
    const { rerender } = render(
      <Table<Row>
        columns={[{ key: "name", header: "Name", render: (r) => r.name }]}
        data={[{ id: "1", name: "Central Clinic" }]}
        rowKey={(r) => r.id}
      />
    );
    expect(screen.getByText("Central Clinic")).toBeInTheDocument();

    rerender(
      <Table<Row>
        columns={[{ key: "name", header: "Name", render: (r) => r.name }]}
        data={[]}
        rowKey={(r) => r.id}
        emptyMessage="Nothing found"
      />
    );
    expect(screen.getByText("Nothing found")).toBeInTheDocument();
  });

  it("supports Dialog open/close, Tabs switching, and Dropdown selection", async () => {
    const user = userEvent.setup();
    const onClose = vi.fn();
    const onSelect = vi.fn();

    render(
      <div>
        <Badge variant="success">Ready</Badge>
        <Dialog open onClose={onClose} title="Confirm Action">
          Dialog Body
        </Dialog>
        <Tabs
          items={[
            { id: "t1", label: "First Tab", content: <div>First Panel</div> },
            { id: "t2", label: "Second Tab", content: <div>Second Panel</div> },
          ]}
        />
        <Dropdown
          label="More"
          items={[{ id: "a1", label: "Inspect", onSelect }]}
        />
        <EmptyState title="Empty View" description="No entries" />
        <ErrorState
          error={
            new ApiClientError({
              message: "Network unreachable",
              kind: "network",
              code: "NETWORK_ERROR",
              correlationId: "corr-xyz",
            })
          }
        />
      </div>
    );

    expect(screen.getByRole("dialog", { name: "Confirm Action" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Close dialog" }));
    expect(onClose).toHaveBeenCalledTimes(1);

    await user.click(screen.getByRole("tab", { name: "Second Tab" }));
    expect(screen.getByText("Second Panel")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "More" }));
    await user.click(screen.getByRole("menuitem", { name: "Inspect" }));
    expect(onSelect).toHaveBeenCalledTimes(1);

    expect(screen.getByText(/corr-xyz/)).toBeInTheDocument();
  });
});
