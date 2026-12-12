import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { ErrorBoundary } from "@/components/feedback";

function BrokenComponent({ shouldThrow }: { shouldThrow: boolean }) {
  if (shouldThrow) {
    throw new Error("Simulated render crash");
  }
  return <div>Recovered View</div>;
}

describe("ErrorBoundary", () => {
  it("catches render errors and recovers on reset", async () => {
    const user = userEvent.setup();
    const consoleSpy = vi.spyOn(console, "error").mockImplementation(() => {});

    let shouldThrow = true;
    const { rerender } = render(
      <ErrorBoundary
        onReset={() => {
          shouldThrow = false;
        }}
      >
        <BrokenComponent shouldThrow={shouldThrow} />
      </ErrorBoundary>
    );

    expect(
      screen.getByRole("heading", { name: /Something went wrong in this view/i })
    ).toBeInTheDocument();
    expect(screen.queryByText(/Simulated render crash/)).not.toBeInTheDocument();

    shouldThrow = false;
    rerender(
      <ErrorBoundary>
        <BrokenComponent shouldThrow={false} />
      </ErrorBoundary>
    );
    await user.click(screen.getByRole("button", { name: /Try Again/i }));
    expect(screen.getByText("Recovered View")).toBeInTheDocument();

    consoleSpy.mockRestore();
  });
});
