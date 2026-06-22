"use client";
import { useEffect, useMemo, useState } from "react";
import { Search, SlidersHorizontal, UserPlus } from "lucide-react";
import { Shell } from "@/components/layout/shell";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { Avatar, AvatarFallback } from "@/components/ui/avatar";
import {
  Select,
  SelectTrigger,
  SelectValue,
  SelectContent,
  SelectItem,
} from "@/components/ui/select";
import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from "@/components/ui/table";
import { SeverityBadge } from "@/components/shared/severity-badge";
import { AlertStatusBadge } from "@/components/shared/status-badge";
import { alerts as fallbackAlerts, analysts as fallbackAnalysts, type AlertItem, type Severity, type AlertStatus } from "@/lib/mock-data";
import { getAlerts, getAnalysts } from "@/lib/api/alerts";

function timeAgo(iso: string) {
  const diffMin = Math.round((Date.now() - new Date(iso).getTime()) / 60000);
  if (diffMin < 60) return `${diffMin}m ago`;
  const h = Math.floor(diffMin / 60);
  return `${h}h ago`;
}

export default function AlertsPage() {
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState<Severity | "all">("all");
  const [status, setStatus] = useState<AlertStatus | "all">("all");
  const [alerts, setAlerts] = useState<AlertItem[]>(fallbackAlerts);
  const [analysts, setAnalysts] = useState(fallbackAnalysts);

  useEffect(() => {
    let cancelled = false;
    async function load() {
      try {
        const [alertData, analystData] = await Promise.all([getAlerts(), getAnalysts()]);
        if (cancelled) return;
        setAlerts(alertData);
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

  const filtered = useMemo(() => {
    return alerts.filter((a) => {
      if (severity !== "all" && a.severity !== severity) return false;
      if (status !== "all" && a.status !== status) return false;
      if (query && !`${a.title} ${a.id} ${a.asset} ${a.sourceIp}`.toLowerCase().includes(query.toLowerCase()))
        return false;
      return true;
    });
  }, [query, severity, status]);

  const unassigned = alerts.filter((a) => !a.analystId).length;

  return (
    <Shell title="Alerts">
      <div className="space-y-4">
        <div className="flex flex-col gap-1 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-lg font-semibold text-foreground">Alert queue</h2>
            <p className="text-sm text-muted-foreground">
              {filtered.length} of {alerts.length} alerts · {unassigned} unassigned
            </p>
          </div>
          <Button size="sm" variant="secondary">
            <SlidersHorizontal className="h-3.5 w-3.5" /> Manage rules
          </Button>
        </div>

        <Card>
          <CardContent className="flex flex-col gap-3 p-3 sm:flex-row sm:items-center">
            <div className="relative flex-1">
              <Search className="absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
              <Input
                placeholder="Search by title, ID, asset, or IP…"
                className="pl-8"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
            </div>
            <Select value={severity} onValueChange={(v) => setSeverity(v as Severity | "all")}>
              <SelectTrigger className="w-full sm:w-40"><SelectValue placeholder="Severity" /></SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All severities</SelectItem>
                <SelectItem value="critical">Critical</SelectItem>
                <SelectItem value="high">High</SelectItem>
                <SelectItem value="medium">Medium</SelectItem>
                <SelectItem value="low">Low</SelectItem>
              </SelectContent>
            </Select>
            <Select value={status} onValueChange={(v) => setStatus(v as AlertStatus | "all")}>
              <SelectTrigger className="w-full sm:w-44"><SelectValue placeholder="Status" /></SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All statuses</SelectItem>
                <SelectItem value="new">New</SelectItem>
                <SelectItem value="triaging">Triaging</SelectItem>
                <SelectItem value="escalated">Escalated</SelectItem>
                <SelectItem value="closed">Closed</SelectItem>
                <SelectItem value="false_positive">False positive</SelectItem>
              </SelectContent>
            </Select>
          </CardContent>
        </Card>

        <Card>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Severity</TableHead>
                  <TableHead>Alert</TableHead>
                  <TableHead className="hidden md:table-cell">Asset</TableHead>
                  <TableHead className="hidden lg:table-cell">MITRE technique</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead className="hidden sm:table-cell">Analyst</TableHead>
                  <TableHead className="hidden sm:table-cell text-right">Time</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filtered.map((a) => {
                  const owner = analysts.find((an) => an.id === a.analystId);
                  return (
                    <TableRow key={a.id}>
                      <TableCell><SeverityBadge severity={a.severity} /></TableCell>
                      <TableCell>
                        <div className="flex flex-col">
                          <span className="text-sm font-medium text-foreground">{a.title}</span>
                          <span className="font-mono text-[11px] text-muted-foreground">{a.id} · {a.sourceIp}</span>
                        </div>
                      </TableCell>
                      <TableCell className="hidden md:table-cell text-sm text-muted-foreground">{a.asset}</TableCell>
                      <TableCell className="hidden lg:table-cell text-xs text-muted-foreground">{a.mitreTechnique}</TableCell>
                      <TableCell><AlertStatusBadge status={a.status} /></TableCell>
                      <TableCell className="hidden sm:table-cell">
                        {owner ? (
                          <div className="flex items-center gap-2">
                            <Avatar className="h-6 w-6"><AvatarFallback className="text-[10px]">{owner.initials}</AvatarFallback></Avatar>
                            <span className="text-xs text-muted-foreground">{owner.name.split(" ")[0]}</span>
                          </div>
                        ) : (
                          <Button variant="ghost" size="sm" className="h-7 text-xs text-muted-foreground">
                            <UserPlus className="h-3.5 w-3.5" /> Assign
                          </Button>
                        )}
                      </TableCell>
                      <TableCell className="hidden sm:table-cell text-right text-xs text-muted-foreground">{timeAgo(a.timestamp)}</TableCell>
                    </TableRow>
                  );
                })}
                {filtered.length === 0 && (
                  <TableRow>
                    <TableCell colSpan={7} className="py-10 text-center text-sm text-muted-foreground">
                      No alerts match these filters.
                    </TableCell>
                  </TableRow>
                )}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      </div>
    </Shell>
  );
}
