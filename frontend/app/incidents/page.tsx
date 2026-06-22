"use client";
import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { ArrowRight, Clock3 } from "lucide-react";
import { Shell } from "@/components/layout/shell";
import { Card, CardContent } from "@/components/ui/card";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Avatar, AvatarFallback } from "@/components/ui/avatar";
import { SeverityBadge } from "@/components/shared/severity-badge";
import { IncidentStatusBadge } from "@/components/shared/status-badge";
import { analysts as fallbackAnalysts, incidents as fallbackIncidents, type Incident, type IncidentStatus } from "@/lib/mock-data";
import { getAnalysts, getIncidents } from "@/lib/api/incidents";
import { cn } from "@/lib/utils";

const tabs: { value: IncidentStatus | "all"; label: string }[] = [
  { value: "all", label: "All" },
  { value: "open", label: "Open" },
  { value: "investigating", label: "Investigating" },
  { value: "contained", label: "Contained" },
  { value: "resolved", label: "Resolved" },
];

export default function IncidentsPage() {
  const [tab, setTab] = useState<IncidentStatus | "all">("all");
  const [incidents, setIncidents] = useState<Incident[]>(fallbackIncidents);
  const [analysts, setAnalysts] = useState(fallbackAnalysts);

  useEffect(() => {
    let cancelled = false;
    async function load() {
      try {
        const [incidentData, analystData] = await Promise.all([getIncidents(), getAnalysts()]);
        if (cancelled) return;
        setIncidents(incidentData);
        setAnalysts(analystData);
      } catch {
        if (cancelled) return;
      }
    }
    load();
    return () => {
      cancelled = true;
    };
  }, []);

  const filtered = useMemo(
    () => (tab === "all" ? incidents : incidents.filter((i) => i.status === tab)),
    [incidents, tab]
  );

  return (
    <Shell title="Incidents">
      <div className="space-y-4">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-lg font-semibold text-foreground">Incident cases</h2>
            <p className="text-sm text-muted-foreground">{filtered.length} of {incidents.length} cases</p>
          </div>
          <Tabs value={tab} onValueChange={(v) => setTab(v as IncidentStatus | "all")}>
            <TabsList>
              {tabs.map((t) => (
                <TabsTrigger key={t.value} value={t.value}>{t.label}</TabsTrigger>
              ))}
            </TabsList>
          </Tabs>
        </div>

        <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
          {filtered.map((inc) => {
            const owner = analysts.find((a) => a.id === inc.assigneeId);
            const slaUrgent = inc.slaHoursRemaining > 0 && inc.slaHoursRemaining <= 2;
            return (
              <Link key={inc.id} href={`/incidents/${inc.id}`}>
                <Card className="h-full transition-colors hover:border-border-strong hover:bg-elevated/30">
                  <CardContent className="p-4">
                    <div className="flex items-start justify-between gap-3">
                      <div className="flex items-center gap-2">
                        <SeverityBadge severity={inc.severity} />
                        <span className="font-mono text-xs text-muted-foreground">{inc.id}</span>
                      </div>
                      <IncidentStatusBadge status={inc.status} />
                    </div>

                    <h3 className="mt-2.5 text-sm font-semibold text-foreground">{inc.title}</h3>
                    <p className="mt-1 line-clamp-2 text-xs leading-relaxed text-muted-foreground">{inc.summary}</p>

                    <div className="mt-3 flex flex-wrap gap-1.5">
                      {inc.tags.map((t) => (
                        <span key={t} className="rounded-full border border-border-strong bg-elevated px-2 py-0.5 text-[10px] text-muted-foreground">
                          #{t}
                        </span>
                      ))}
                    </div>

                    <div className="mt-4 flex items-center justify-between border-t border-border pt-3">
                      <div className="flex items-center gap-2">
                        <Avatar className="h-6 w-6"><AvatarFallback className="text-[10px]">{owner?.initials}</AvatarFallback></Avatar>
                        <span className="text-xs text-muted-foreground">{owner?.name}</span>
                      </div>
                      {inc.status !== "resolved" && inc.status !== "closed" ? (
                        <span className={cn("flex items-center gap-1 text-[11px]", slaUrgent ? "text-critical" : "text-muted-foreground")}>
                          <Clock3 className="h-3 w-3" /> SLA {inc.slaHoursRemaining}h
                        </span>
                      ) : (
                        <span className="flex items-center gap-1 text-[11px] text-success">
                          <ArrowRight className="h-3 w-3 rotate-45" /> Closed out
                        </span>
                      )}
                    </div>
                  </CardContent>
                </Card>
              </Link>
            );
          })}
        </div>
      </div>
    </Shell>
  );
}
