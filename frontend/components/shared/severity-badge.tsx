import { Badge } from "@/components/ui/badge";
import type { Severity } from "@/lib/mock-data";
import { cn } from "@/lib/utils";

const dotColor: Record<Severity, string> = {
  critical: "bg-critical",
  high: "bg-high",
  medium: "bg-medium",
  low: "bg-low",
  info: "bg-info",
};

export function SeverityBadge({ severity, className }: { severity: Severity; className?: string }) {
  return (
    <Badge variant={severity} className={cn("gap-1.5", className)}>
      <span className={cn("h-1.5 w-1.5 rounded-full", dotColor[severity])} />
      {severity}
    </Badge>
  );
}
