import { forwardRef, useId, type InputHTMLAttributes } from "react";
import { cn } from "@/utils/cn";

export interface RadioOption {
  label: string;
  value: string;
  description?: string;
  disabled?: boolean;
}

export interface RadioGroupProps
  extends Omit<InputHTMLAttributes<HTMLInputElement>, "type"> {
  label?: string;
  name: string;
  options: RadioOption[];
  error?: string;
  orientation?: "vertical" | "horizontal";
}

export const RadioGroup = forwardRef<HTMLInputElement, RadioGroupProps>(
  ({ label, name, options, error, orientation = "vertical", className, ...props }, ref) => {
    const groupId = useId();
    const errorId = `${groupId}-error`;

    return (
      <fieldset className="space-y-2" aria-describedby={error ? errorId : undefined}>
        {label && <legend className="text-sm font-medium text-slate-700">{label}</legend>}
        <div
          className={cn(
            "flex gap-3",
            orientation === "vertical" ? "flex-col" : "flex-row flex-wrap",
            className
          )}
        >
          {options.map((opt, index) => {
            const optionId = `${groupId}-${opt.value}`;
            return (
              <div key={opt.value} className="flex items-start gap-2.5">
                <input
                  ref={typeof ref === "function" ? ref : index === 0 ? ref : undefined}
                  id={optionId}
                  name={name}
                  type="radio"
                  value={opt.value}
                  disabled={opt.disabled || props.disabled}
                  className="mt-0.5 h-4 w-4 border-slate-300 text-primary-600 focus:ring-2 focus:ring-primary-500"
                  {...props}
                />
                <div className="text-sm">
                  <label htmlFor={optionId} className="font-medium text-slate-700 cursor-pointer">
                    {opt.label}
                  </label>
                  {opt.description && <p className="text-xs text-slate-500">{opt.description}</p>}
                </div>
              </div>
            );
          })}
        </div>
        {error && (
          <p id={errorId} role="alert" className="text-xs font-medium text-red-600">
            {error}
          </p>
        )}
      </fieldset>
    );
  }
);

RadioGroup.displayName = "RadioGroup";
