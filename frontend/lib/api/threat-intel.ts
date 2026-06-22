/**
 * Threat Intel data service.
 *
 * No "Threat Intel" page and no corresponding dataset exist in
 * `lib/mock-data.ts` yet — this file is a placeholder so the service
 * surface (and the future UI → lib/api/* → FastAPI swap) is already in
 * place once that page and its mock data are built. Add the shape you need
 * to `lib/mock-data.ts`, then replace the empty-array bodies below the same
 * way the other files in `lib/api/` wrap their data.
 */

export interface ThreatIndicator {
  type: "ip" | "domain" | "hash" | "url";
  value: string;
  verdict: "malicious" | "suspicious" | "benign";
  firstSeen: string;
  lastSeen: string;
  source: string;
  tags: string[];
}

async function networkDelay(ms = 300): Promise<void> {
  await new Promise((resolve) => setTimeout(resolve, ms));
}

/** All known threat indicators. Returns an empty list until real mock data exists. */
export async function getThreatIndicators(): Promise<ThreatIndicator[]> {
  await networkDelay();
  return [];
}

/** A single threat indicator by value, or `undefined` if not found. */
export async function getThreatIndicatorByValue(
  value: string
): Promise<ThreatIndicator | undefined> {
  await networkDelay();
  const indicators = await getThreatIndicators();
  return indicators.find((i) => i.value === value);
}
