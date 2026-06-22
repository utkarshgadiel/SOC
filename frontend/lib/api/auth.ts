export { signup, login, logout, sendVerificationEmail, AuthError } from "@/lib/auth";
export type { AuthErrorCode } from "@/lib/auth";

/**
 * Auth data service.
 *
 * Unlike the other files in `lib/api/`, there's no mock data and no
 * artificial latency to simulate here — `lib/auth.ts` already talks to a
 * real backend (Firebase Authentication), which has its own real network
 * latency. This file exists purely to keep one consistent import surface:
 * UI code imports auth actions from `lib/api/auth.ts`, the same way it
 * imports dashboard/incidents/alerts data from `lib/api/*`, rather than
 * reaching into `lib/auth.ts` directly. If auth logic ever needs to move
 * behind your own FastAPI backend instead of (or in addition to) Firebase,
 * this is the one file that changes.
 */