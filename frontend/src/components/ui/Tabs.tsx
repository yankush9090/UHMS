import { useState, type ReactNode } from "react";
import { cn } from "@/utils/cn";

export interface TabItem {
  id: string;
  label: string;
  content: ReactNode;
  disabled?: boolean;
}

export interface TabsProps {
  items: TabItem[];
  defaultTabId?: string;
  className?: string;
}

export function Tabs({ items, defaultTabId, className }: TabsProps) {
  const [activeId, setActiveId] = useState<string>(defaultTabId ?? items[0]?.id ?? "");
  const activeTab = items.find((item) => item.id === activeId) ?? items[0];

  if (items.length === 0) {
    return null;
  }

  return (
    <div className={cn("space-y-4", className)}>
      <div role="tablist" className="flex flex-wrap gap-1 border-b border-border">
        {items.map((item) => {
          const isActive = item.id === activeTab?.id;
          return (
            <button
              key={item.id}
              type="button"
              role="tab"
              aria-selected={isActive}
              disabled={item.disabled}
              onClick={() => setActiveId(item.id)}
              className={cn(
                "-mb-px border-b-2 px-4 py-2.5 text-sm font-medium transition-colors",
                "disabled:pointer-events-none disabled:opacity-50",
                isActive
                  ? "border-primary-600 text-primary-700"
                  : "border-transparent text-slate-600 hover:border-slate-300 hover:text-slate-900"
              )}
            >
              {item.label}
            </button>
          );
        })}
      </div>
      {activeTab && (
        <div role="tabpanel" className="pt-1">
          {activeTab.content}
        </div>
      )}
    </div>
  );
}
