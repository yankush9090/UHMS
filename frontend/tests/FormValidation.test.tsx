import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { AppProviders } from "@/app/providers";
import { PreferencesForm } from "@/features/preferences/PreferencesForm";

describe("Form Validation (React Hook Form + Zod)", () => {
  it("shows validation error when workspace label is too short", async () => {
    const user = userEvent.setup();
    const onValid = vi.fn();

    render(
      <AppProviders>
        <PreferencesForm onSubmitValid={onValid} />
      </AppProviders>
    );

    const input = screen.getByLabelText(/Workspace Label/i);
    await user.clear(input);
    await user.type(input, "A");
    await user.click(screen.getByRole("button", { name: /Apply Preferences/i }));

    expect(
      await screen.findByText(/Workspace label must be at least 2 characters/i)
    ).toBeInTheDocument();
    expect(onValid).not.toHaveBeenCalled();
  });

  it("submits valid form values and updates UI state", async () => {
    const user = userEvent.setup();
    const onValid = vi.fn();

    render(
      <AppProviders>
        <PreferencesForm onSubmitValid={onValid} />
      </AppProviders>
    );

    const input = screen.getByLabelText(/Workspace Label/i);
    await user.clear(input);
    await user.type(input, "North Campus");
    await user.selectOptions(screen.getByLabelText(/Preferred Date Format/i), "dmy");
    await user.click(screen.getByLabelText(/Compact/i));
    await user.click(screen.getByRole("button", { name: /Apply Preferences/i }));

    await waitFor(() => {
      expect(onValid).toHaveBeenCalledWith(
        expect.objectContaining({
          workspaceLabel: "North Campus",
          dateFormat: "dmy",
          density: "compact",
        })
      );
    });
  });
});
