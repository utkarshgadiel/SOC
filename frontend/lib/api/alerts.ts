import { type AlertItem, type Analyst } from "@/lib/mock-data";
import { auth } from "@/lib/firebase";

const API = process.env.NEXT_PUBLIC_API_BASE_URL;

async function authHeaders(): Promise<HeadersInit> {
  const token = await auth.currentUser?.getIdToken();
  return { Authorization: `Bearer ${token ?? ""}`, "Content-Type": "application/json" };
}

/** The full alert queue. */
export async function getAlerts(): Promise<AlertItem[]> {
  const res = await fetch(`${API}/alerts`, { headers: await authHeaders() });
  if (!res.ok) throw new Error(`getAlerts failed: ${res.status}`);
  return res.json();
}

/** Analyst directory. */
export async function getAnalysts(): Promise<Analyst[]> {
  const res = await fetch(`${API}/analysts`, { headers: await authHeaders() });
  if (!res.ok) throw new Error(`getAnalysts failed: ${res.status}`);
  return res.json();
}