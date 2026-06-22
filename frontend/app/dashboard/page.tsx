"use client";

import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { ArrowDownRight, ArrowUpRight, FolderKanban, ShieldAlert, Timer, ListChecks, ArrowRight } from "lucide-react";
import { Shell } from "@/components/layout/shell";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Avatar, AvatarFallback } from "@/components/ui/avatar";
import { SeverityBadge } from "@/components/shared/severity-badge";
import { AlertStatusBadge, IncidentStatusBadge } from "@/components/shared/status-badge";
import { EventsAreaChart } from "@/components/charts/events-area-chart";
import { SeverityDonut } from "@/components/charts/severity-donut";
import { AttackBarChart } from "@/components/charts/attack-bar-chart";
import { analysts as fallbackAnalysts, type AlertItem, type Incident } from "@/lib/mock-data";
import {
  getActiveIncidents,
  getAnalysts,
  getEventsTimeline,
  getKpis,
  getRecentAlerts,
  getSeverityBreakdown,
  getTopAttackTechniques,
  type AttackTechnique,
  type DashboardKpis,
  type EventsTimelinePoint,
  type SeverityBreakdownItem,
} from "@/lib/api/dashboard";

function analystFor(id: string | null) {
  return fallbackAnalysts.find((a) => a.id === id);
}

export default function DashboardPage() {
  const [kpis, setKpis] = useState<DashboardKpis | null>(null);
  const [activeIncidents, setActiveIncidents] = useState<Incident[]>([]);
  const [recentAlerts, setRecentAlerts] = useState<AlertItem[]>([]);
  const [analysts, setAnalysts] = useState(fallbackAnalysts);
  const [eventsTimeline, setEventsTimeline] = useState<EventsTimelinePoint[]>([]);
  const [severityBreakdown, setSeverityBreakdown] = useState<SeverityBreakdownItem[]>([]);
  const [topAttackTechniques, setTopAttackTechniques] = useState<AttackTechnique[]>([]);

  useEffect(() => {
    let cancelled = false;
    async function load() {
      try {
        const [
          kpiData,
          incidentData,
          alertData,
          analystData,
          timelineData,
          severityData,
          techniqueData,
        ] = await Promise.all([
          getKpis(),
          getActiveIncidents(),
          getRecentAlerts(),
          getAnalysts(),
          getEventsTimeline(),
          getSeverityBreakdown(),
          getTopAttackTechniques(),
        ]);
        if (cancelled) return;
        setKpis(kpiData);
        setActiveIncidents(incidentData);
        setRecentAlerts(alertData);
        setAnalysts(analystData);
        setEventsTimeline(timelineData);
        setSeverityBreakdown(severityData);
        setTopAttackTechniques(techniqueData);
      } catch {
        if (cancelled) return;
      }
    }
    load();
    return () => {
      cancelled = true;
    };
  }, []);

  const visibleKpis = useMemo(
    () =>
      kpis ?? {
        openIncidents: activeIncidents.length,
        criticalAlerts24h: recentAlerts.filter((a) => a.severity === "critical").length,
        meanTimeToRespondMin: 0,
        alertsTriagedToday: 0,
        alertsTriagedDelta: 0,
        mttrDeltaMin: 0,
      },
    [activeIncidents.length, kpis, recentAlerts]
  );

  function analystForLive(id: string | null) {
    return analysts.find((a) => a.id === id) ?? analystFor(id);
  }

  return (
    <Shell title="Dashboard">
      <div className="space-y-6">
        {/* KPI row */}
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <KpiCard
            label="Open incidents"
            value={String(visibleKpis.openIncidents)}
            icon={FolderKanban}
            trend={{ value: "2 new today", positive: false }}
          />
          <KpiCard
            label="Critical alerts (24h)"
            value={String(visibleKpis.criticalAlerts24h)}
            icon={ShieldAlert}
            trend={{ value: "+3 vs yesterday", positive: false }}
          />
          <KpiCard
            label="Mean time to respond"
            value={`${visibleKpis.meanTimeToRespondMin}m`}
            icon={Timer}
            trend={{ value: `${visibleKpis.mttrDeltaMin}m vs last week`, positive: true }}
          />
          <KpiCard
            label="Alerts triaged today"
            value={String(visibleKpis.alertsTriagedToday)}
            icon={ListChecks}
            trend={{ value: `+${visibleKpis.alertsTriagedDelta}%`, positive: true }}
          />
        </div>

        {/* Charts row */}
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
          <Card className="lg:col-span-2">
            <CardHeader className="flex-row items-center justify-between">
              <div>
                <CardTitle>Event volume — last 24h</CardTitle>
                <CardDescription>Stacked by severity, hourly buckets</CardDescription>
              </div>
              <div className="flex gap-3 text-[11px] text-muted-foreground">
                <Legend color="bg-critical" label="Critical" />
                <Legend color="bg-high" label="High" />
                <Legend color="bg-medium" label="Medium" />
                <Legend color="bg-low" label="Low" />
              </div>
            </CardHeader>
            <CardContent>
              <EventsAreaChart data={eventsTimeline} />
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Open alerts by severity</CardTitle>
              <CardDescription>Currently unresolved</CardDescription>
            </CardHeader>
            <CardContent>
              <SeverityDonut data={severityBreakdown} />
            </CardContent>
          </Card>
        </div>

        <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
          {/* Active incidents */}
          <Card className="lg:col-span-2">
            <CardHeader className="flex-row items-center justify-between">
              <div>
                <CardTitle>Active incidents</CardTitle>
                <CardDescription>Requiring analyst attention</CardDescription>
              </div>
              <Link href="/incidents">
                <Button variant="ghost" size="sm">
                  View all <ArrowRight className="h-3.5 w-3.5" />
                </Button>
              </Link>
            </CardHeader>
            <CardContent className="space-y-2">
              {activeIncidents.map((inc) => {
                const owner = analystForLive(inc.assigneeId);
                return (
                  <Link
                    key={inc.id}
                    href={`/incidents/${inc.id}`}
                    className="flex items-center gap-3 rounded-md border border-border bg-elevated/40 p-3 transition-colors hover:bg-elevated"
                  >
                    <SeverityBadge severity={inc.severity} />
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-xs text-muted-foreground">{inc.id}</span>
                        <IncidentStatusBadge status={inc.status} />
                      </div>
                      <p className="mt-0.5 truncate text-sm font-medium text-foreground">{inc.title}</p>
                    </div>
                    <Avatar className="hidden h-7 w-7 sm:flex">
                      <AvatarFallback>{owner?.initials}</AvatarFallback>
                    </Avatar>
                  </Link>
                );
              })}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Top attack techniques</CardTitle>
              <CardDescription>MITRE ATT&CK, last 7 days</CardDescription>
            </CardHeader>
            <CardContent>
              <AttackBarChart data={topAttackTechniques} />
            </CardContent>
          </Card>
        </div>

        {/* Recent alerts table */}
        <Card>
          <CardHeader className="flex-row items-center justify-between">
            <div>
              <CardTitle>Recent alerts</CardTitle>
              <CardDescription>Most recent activity across all sources</CardDescription>
            </div>
            <Link href="/alerts">
              <Button variant="ghost" size="sm">
                View all <ArrowRight className="h-3.5 w-3.5" />
              </Button>
            </Link>
          </CardHeader>
          <CardContent className="overflow-x-auto">
            <div className="min-w-[640px] space-y-1">
              {recentAlerts.map((a) => (
                <div key={a.id} className="flex items-center gap-3 rounded-md px-2 py-2 hover:bg-elevated/50">
                  <SeverityBadge severity={a.severity} />
                  <span className="w-24 shrink-0 font-mono text-xs text-muted-foreground">{a.id}</span>
                  <span className="min-w-0 flex-1 truncate text-sm text-foreground">{a.title}</span>
                  <span className="hidden w-32 shrink-0 truncate text-xs text-muted-foreground md:block">{a.asset}</span>
                  <AlertStatusBadge status={a.status} />
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      </div>
    </Shell>
  );
}

function Legend({ color, label }: { color: string; label: string }) {
  return (
    <span className="flex items-center gap-1.5">
      <span className={`h-1.5 w-1.5 rounded-full ${color}`} />
      {label}
    </span>
  );
}

function KpiCard({
  label,
  value,
  icon: Icon,
  trend,
}: {
  label: string;
  value: string;
  icon: React.ElementType;
  trend: { value: string; positive: boolean };
}) {
  return (
    <Card>
      <CardContent className="p-4">
        <div className="flex items-center justify-between">
          <span className="text-xs text-muted-foreground">{label}</span>
          <Icon className="h-4 w-4 text-primary" />
        </div>
        <div className="mt-2 font-mono text-2xl font-semibold text-foreground">{value}</div>
        <div className={`mt-1 flex items-center gap-1 text-[11px] ${trend.positive ? "text-success" : "text-high"}`}>
          {trend.positive ? <ArrowDownRight className="h-3 w-3" /> : <ArrowUpRight className="h-3 w-3" />}
          {trend.value}
        </div>
      </CardContent>
    </Card>
  );
}
