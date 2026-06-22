import { alerts } from "@/lib/mock-data";
import { cn } from "@/lib/utils";

const dotColor: Record<string, string> = {
  critical: "bg-critical",
  high: "bg-high",
  medium: "bg-medium",
  low: "bg-low",
  info: "bg-info",
};

export function LiveTicker() {
  const items = [...alerts.slice(0, 10), ...alerts.slice(0, 10)];
  return (
    <div className="relative flex h-9 items-center overflow-hidden border-b border-border bg-card">
      <div className="flex shrink-0 items-center gap-2 border-r border-border bg-card px-3 text-[11px] font-medium uppercase tracking-wider text-primary">
        <span className="h-1.5 w-1.5 rounded-full bg-primary animate-pulse-dot" />
        Live feed
      </div>
      <div className="flex w-max animate-marquee whitespace-nowrap">
        {items.map((a, i) => (
          <span key={`${a.id}-${i}`} className="mx-4 inline-flex items-center gap-2 font-mono text-[12px] text-muted-foreground">
            <span className={cn("h-1.5 w-1.5 rounded-full", dotColor[a.severity])} />
            <span className="text-foreground/80">{a.id}</span>
            <span>{a.title}</span>
            <span className="text-border-strong">·</span>
            <span>{a.asset}</span>
          </span>
        ))}
      </div>
    </div>
  );
}
