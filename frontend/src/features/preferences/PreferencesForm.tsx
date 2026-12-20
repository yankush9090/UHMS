import { zodResolver } from "@hookform/resolvers/zod";
import { useForm } from "react-hook-form";
import { z } from "zod";
import {
  Button,
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
  Checkbox,
  Input,
  RadioGroup,
  Select,
} from "@/components/ui";
import { useUiStore } from "@/stores/uiStore";

export const workspacePreferencesSchema = z.object({
  workspaceLabel: z
    .string()
    .trim()
    .min(2, "Workspace label must be at least 2 characters.")
    .max(50, "Workspace label must be 50 characters or fewer."),
  dateFormat: z.enum(["iso", "dmy", "mdy"], {
    errorMap: () => ({ message: "Select a valid date display format." }),
  }),
  density: z.enum(["comfortable", "compact"], {
    errorMap: () => ({ message: "Select a layout density." }),
  }),
  collapseSidebarByDefault: z.boolean(),
});

export type WorkspacePreferencesValues = z.infer<typeof workspacePreferencesSchema>;

export interface PreferencesFormProps {
  onSubmitValid?: (values: WorkspacePreferencesValues) => void;
}

export function PreferencesForm({ onSubmitValid }: PreferencesFormProps) {
  const sidebarCollapsed = useUiStore((s) => s.sidebarCollapsed);
  const setSidebarCollapsed = useUiStore((s) => s.setSidebarCollapsed);
  const addToast = useUiStore((s) => s.addToast);

  const {
    register,
    handleSubmit,
    formState: { errors, isSubmitting },
    reset,
  } = useForm<WorkspacePreferencesValues>({
    resolver: zodResolver(workspacePreferencesSchema),
    defaultValues: {
      workspaceLabel: "UHMS Foundation",
      dateFormat: "iso",
      density: "comfortable",
      collapseSidebarByDefault: sidebarCollapsed,
    },
  });

  const handleFormSubmit = (values: WorkspacePreferencesValues) => {
    setSidebarCollapsed(values.collapseSidebarByDefault);
    addToast({
      title: "Preferences Applied",
      description: `Updated display settings for "${values.workspaceLabel}".`,
      variant: "success",
    });
    onSubmitValid?.(values);
  };

  return (
    <form onSubmit={handleSubmit(handleFormSubmit)} noValidate>
      <Card>
        <CardHeader>
          <CardTitle>Client Display Preferences</CardTitle>
          <CardDescription>
            Validated client-side form foundation using React Hook Form and Zod.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-5">
          <Input
            label="Workspace Label"
            required
            placeholder="Enter workspace label"
            helperText="Non-sensitive UI display title for the current browser session."
            error={errors.workspaceLabel?.message}
            {...register("workspaceLabel")}
          />

          <Select
            label="Preferred Date Format"
            required
            placeholder="Select format"
            options={[
              { label: "ISO 8601 (YYYY-MM-DD)", value: "iso" },
              { label: "Day / Month / Year (DD/MM/YYYY)", value: "dmy" },
              { label: "Month / Day / Year (MM/DD/YYYY)", value: "mdy" },
            ]}
            error={errors.dateFormat?.message}
            {...register("dateFormat")}
          />

          <RadioGroup
            label="Interface Density"
            orientation="horizontal"
            options={[
              {
                label: "Comfortable",
                value: "comfortable",
                description: "Standard enterprise clinical spacing",
              },
              {
                label: "Compact",
                value: "compact",
                description: "Higher density for data-heavy tables",
              },
            ]}
            error={errors.density?.message}
            {...register("density")}
          />

          <Checkbox
            label="Collapse desktop sidebar"
            description="Keep the primary navigation rail compact on desktop screens."
            error={errors.collapseSidebarByDefault?.message}
            {...register("collapseSidebarByDefault")}
          />
        </CardContent>
        <CardFooter>
          <Button type="button" variant="outline" onClick={() => reset()}>
            Reset
          </Button>
          <Button type="submit" loading={isSubmitting}>
            Apply Preferences
          </Button>
        </CardFooter>
      </Card>
    </form>
  );
}
