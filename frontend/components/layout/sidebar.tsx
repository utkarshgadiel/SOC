"use client";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { LayoutDashboard, ShieldAlert, FolderKanban, Bot, ShieldHalf, Radio } from "lucide-react";
import { cn } from "@/lib/utils";

const nav = [
  { href: "/dashboard", label: "Dashboard", icon: LayoutDashboard },
  { href: "/alerts", label: "Alerts", icon: ShieldAlert },
  { href: "/incidents", label: "Incidents", icon: FolderKanban },
  { href: "/ai-investigation", label: "AI Investigation", icon: Bot },
];

export function SidebarNav({ onNavigate }: { onNavigate?: () => void }) {
  const pathname = usePathname();
  return (
    <div className="flex h-full flex-col">
      <div className="flex h-14 items-center gap-2 border-b border-border px-4">
        <div className="flex h-7 w-7 items-center justify-center rounded-md bg-primary/10 text-primary">
          <ShieldHalf className="h-4 w-4" />
        </div>
        <div className="flex flex-col leading-none">
          <span className="font-mono text-sm font-semibold tracking-wide text-foreground">Gadiel SOC</span>
          <span className="text-[10px] uppercase tracking-widest text-muted-foreground">SOC Console</span>
        </div>
      </div>

      <nav className="flex-1 space-y-1 p-3">
        {nav.map((item) => {
          const active = pathname === item.href || pathname?.startsWith(item.href + "/");
          const Icon = item.icon;
          return (
            <Link
              key={item.href}
              href={item.href}
              onClick={onNavigate}
              className={cn(
                "flex items-center gap-3 rounded-md px-3 py-2 text-sm font-medium transition-colors",
                active
                  ? "bg-elevated text-foreground"
                  : "text-muted-foreground hover:bg-elevated/60 hover:text-foreground"
              )}
            >
              <Icon className={cn("h-4 w-4", active && "text-primary")} />
              {item.label}
              {active && <span className="ml-auto h-1.5 w-1.5 rounded-full bg-primary animate-pulse-dot" />}
            </Link>
          );
        })}
      </nav>

      <div className="m-3 rounded-md border border-border bg-elevated/60 p-3">
        <div className="flex items-center gap-2 text-xs font-medium text-foreground">
          <Radio className="h-3.5 w-3.5 text-primary" />
          Feed status
        </div>
        <p className="mt-1 text-[11px] leading-relaxed text-muted-foreground">
          4 log sources connected · last sync 6s ago
        </p>
      </div>
    </div>
  );
}
