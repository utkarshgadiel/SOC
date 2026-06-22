import { type AlertItem, type Analyst, type Incident } from "@/lib/mock-data";
import { auth } from "@/lib/firebase";

const API = process.env.NEXT_PUBLIC_API_BASE_URL;

async function authHeaders(): Promise<HeadersInit> {
  const token = await auth.currentUser?.getIdToken();
  return { Authorization: `Bearer ${token ?? ""}`, "Content-Type": "application/json" };
}

export interface DashboardKpis {
  openIncidents: number;
  criticalAlerts24h: number;
  meanTimeToRespondMin: number;
  alertsTriagedToday: number;
  alertsTriagedDelta: number;
  mttrDeltaMin: number;
}

export interface EventsTimelinePoint {
  hour: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface SeverityBreakdownItem {
  name: string;
  value: number;
  key: string;
}

export interface AttackTechnique {
  name: string;
  count: number;
}

/** Top-line KPI tiles. */
export async function getKpis(): Promise<DashboardKpis> {
  const res = await fetch(`${API}/dashboard/kpis`, { headers: await authHeaders() });
  if (!res.ok) throw new Error(`getKpis failed: ${res.status}`);
  return res.json();
}

/** Incidents still requiring analyst attention, capped to limit. */
export async function getActiveIncidents(limit = 4): Promise<Incident[]> {
  const res = await fetch(`${API}/incidents?status=active&limit=${limit}`, { headers: await authHeaders() });
  if (!res.ok) throw new Error(`getActiveIncidents failed: ${res.status}`);
  return res.json();
}

/** Most recent alerts, capped to limit. */
export async function getRecentAlerts(limit = 6): Promise<AlertItem[]> {
  const res = await fetch(`${API}/alerts?limit=${limit}`, { headers: await authHeaders() });
  if (!res.ok) throw new Error(`getRecentAlerts failed: ${res.status}`);
  return res.json();
}

/** Analyst directory. */
export async function getAnalysts(): Promise<Analyst[]> {
  const res = await fetch(`${API}/analysts`, { headers: await authHeaders() });
  if (!res.ok) throw new Error(`getAnalysts failed: ${res.status}`);
  return res.json();
}
export async function getEventsTimeline(): Promise<EventsTimelinePoint[]> {
  const res = await fetch(`${API}/dashboard/events-timeline`, {
    headers: await authHeaders(),
  });
  if (!res.ok) throw new Error(`getEventsTimeline failed: ${res.status}`);
  return res.json();
}

export async function getSeverityBreakdown(): Promise<SeverityBreakdownItem[]> {
  const res = await fetch(`${API}/dashboard/severity-breakdown`, {
    headers: await authHeaders(),
  });
  if (!res.ok) throw new Error(`getSeverityBreakdown failed: ${res.status}`);
  return res.json();
}

export async function getTopAttackTechniques(): Promise<AttackTechnique[]> {
  const res = await fetch(`${API}/dashboard/top-attack-techniques`, {
    headers: await authHeaders(),
  });
  if (!res.ok) throw new Error(`getTopAttackTechniques failed: ${res.status}`);
  return res.json();
}