import { type AiMessage } from "@/lib/mock-data";
import { auth } from "@/lib/firebase";

const API = process.env.NEXT_PUBLIC_API_BASE_URL;

async function authHeaders(): Promise<HeadersInit> {
  const token = await auth.currentUser?.getIdToken();
  return { Authorization: `Bearer ${token ?? ""}`, "Content-Type": "application/json" };
}

/**
 * Seed transcript shown when the AI Investigation panel first loads.
 * Note: new-message replies are still handled client-side.
 */
export async function getConversation(): Promise<AiMessage[]> {
  const res = await fetch(`${API}/ai-investigation/conversation`, { headers: await authHeaders() });
  if (!res.ok) throw new Error(`getConversation failed: ${res.status}`);
  return res.json();
}

/** Quick-prompt suggestions shown under the message composer. */
export async function getSuggestedPrompts(): Promise<string[]> {
  const res = await fetch(`${API}/ai-investigation/suggested-prompts`, { headers: await authHeaders() });
  if (!res.ok) throw new Error(`getSuggestedPrompts failed: ${res.status}`);
  return res.json();
}

/**
 * Result of a fresh investigation run, returned by
 * `POST /ai-investigation/run/{incidentId}`. Field names here define what
 * the UI expects — adjust if the backend's actual response shape differs.
 */
export interface InvestigationResult {
  /** Chat-style message to append to the conversation timeline. */
  message: AiMessage;
  /** 0–100 correlation/finding confidence shown in the sidebar. */
  confidence: number;
  /** Short label next to the confidence number, e.g. "shared infrastructure". */
  confidenceLabel: string;
  /** Executive summary paragraph. */
  summary: string;
  /** Recommended next actions, in priority order. */
  recommendations: string[];
}

/**
 * Triggers a fresh AI investigation run for the given incident.
 *
 * The frontend never calls Groq or the internal `/internal/incidents/{id}/investigate`
 * route directly — this is the only entry point, proxied through our own backend.
 */
export async function runInvestigation(incidentId: string): Promise<InvestigationResult> {
  let res: Response;
  try {
    res = await fetch(`${API}/ai-investigation/run/${incidentId}`, {
      method: "POST",
      headers: await authHeaders(),
    });
  } catch {
    throw new Error("Investigation service unavailable.");
  }

  if (!res.ok) {
    throw new Error("Investigation service unavailable.");
  }

  return res.json();
}