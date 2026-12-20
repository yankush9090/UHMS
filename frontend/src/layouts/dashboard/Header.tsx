import { Bell, Menu, UserCircle2 } from "lucide-react";
import { Badge } from "@/components/ui/Badge";
import { Dropdown, type DropdownItem } from "@/components/ui/Dropdown";
import { useAuthContextStore } from "@/stores/authContextStore";
import { useUiStore } from "@/stores/uiStore";

export function Header() {
  const setMobileNavOpen = useUiStore((s) => s.setMobileNavOpen);
  const addToast = useUiStore((s) => s.addToast);
  const authStatus = useAuthContextStore((s) => s.status);

  const profileMenuItems: DropdownItem[] = [
    {
      id: "auth-status",
      label:
        authStatus === "authenticated"
          ? "Session Active"
          : "Authentication: Pending AUTH Module",
      disabled: true,
    },
    {
      id: "profile-placeholder",
      label: "User Profile (Available in AUTH)",
      disabled: true,
    },
  ];

  return (
    <header className="sticky top-0 z-30 flex h-16 items-center justify-between border-b border-border bg-surface px-4 sm:px-6">
      <div className="flex items-center gap-3">
        <button
          type="button"
          onClick={() => setMobileNavOpen(true)}
          aria-label="Open navigation menu"
          className="inline-flex items-center justify-center rounded-md p-2 text-slate-600 hover:bg-slate-100 hover:text-slate-900 lg:hidden"
        >
          <Menu className="h-5 w-5" aria-hidden="true" />
        </button>
        <div className="hidden items-center gap-2 sm:flex">
          <span className="text-sm font-medium text-slate-700">Enterprise Platform</span>
          <Badge variant="primary">BASE</Badge>
        </div>
      </div>

      <div className="flex items-center gap-2 sm:gap-3">
        <button
          type="button"
          aria-label="Notifications placeholder"
          onClick={() =>
            addToast({
              title: "Notifications",
              description: "Notification feeds will connect when the NOTIFICATION module is added.",
              variant: "info",
            })
          }
          className="relative rounded-md p-2 text-slate-600 hover:bg-slate-100 hover:text-slate-900"
        >
          <Bell className="h-5 w-5" aria-hidden="true" />
        </button>

        <Dropdown
          label="User menu"
          items={profileMenuItems}
          trigger={
            <span className="inline-flex items-center gap-2">
              <UserCircle2 className="h-5 w-5 text-slate-500" aria-hidden="true" />
              <span className="hidden text-sm font-medium text-slate-700 sm:inline">
                Workspace Account
              </span>
            </span>
          }
        />
      </div>
    </header>
  );
}
