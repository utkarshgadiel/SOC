import { Badge } from "@/components/ui/badge";
import type { AlertStatus, IncidentStatus } from "@/lib/mock-data";

const alertStatusMap: Record<AlertStatus, { label: string; variant: "primary" | "info" | "success" | "default" }> = {
  new: { label: "New", variant: "primary" },
  triaging: { label: "Triaging", variant: "info" },
  escalated: { label: "Escalated", variant: "default" },
  closed: { label: "Closed", variant: "success" },
  false_positive: { label: "False positive", variant: "info" },
};

const incidentStatusMap: Record<IncidentStatus, { label: string; variant: "primary" | "info" | "success" | "default" }> = {
  open: { label: "Open", variant: "primary" },
  investigating: { label: "Investigating", variant: "info" },
  contained: { label: "Contained", variant: "default" },
  resolved: { label: "Resolved", variant: "success" },
  closed: { label: "Closed", variant: "success" },
};

export function AlertStatusBadge({ status }: { status: AlertStatus }) {
  const m = alertStatusMap[status];
  return <Badge variant={m.variant}>{m.label}</Badge>;
}

export function IncidentStatusBadge({ status }: { status: IncidentStatus }) {
  const m = incidentStatusMap[status];
  return <Badge variant={m.variant}>{m.label}</Badge>;
}
