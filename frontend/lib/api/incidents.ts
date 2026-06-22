import { type Incident, type AlertItem, type Analyst } from "@/lib/mock-data";
import { auth } from "@/lib/firebase";

const API = process.env.NEXT_PUBLIC_API_BASE_URL;

async function authHeaders(): Promise<HeadersInit> {
  const token = await auth.currentUser?.getIdToken();
  return { Authorization: `Bearer ${token ?? ""}`, "Content-Type": "application/json" };
}

/** All incident cases. */
export async function getIncidents(): Promise<Incident[]> {
  const res = await fetch(`${API}/incidents`, { headers: await authHeaders() });
  if (!res.ok) throw new Error(`getIncidents failed: ${res.status}`);
  return res.json();
}

/** A single incident by id, or `undefined` if not found. */
export async function getIncidentById(id: string): Promise<Incident | undefined> {
  const res = await fetch(`${API}/incidents/${id}`, { headers: await authHeaders() });
  if (res.status === 404) return undefined;
  if (!res.ok) throw new Error(`getIncidentById failed: ${res.status}`);
  return res.json();
}

/** Alerts linked to an incident's relatedAlertIds. */
export async function getRelatedAlerts(alertIds: string[]): Promise<AlertItem[]> {
  if (!alertIds.length) return [];
  const res = await fetch(`${API}/alerts?ids=${alertIds.join(",")}`, { headers: await authHeaders() });
  if (!res.ok) throw new Error(`getRelatedAlerts failed: ${res.status}`);
  return res.json();
}

/** Analyst directory. */
export async function getAnalysts(): Promise<Analyst[]> {
  const res = await fetch(`${API}/analysts`, { headers: await authHeaders() });
  if (!res.ok) throw new Error(`getAnalysts failed: ${res.status}`);
  return res.json();
}