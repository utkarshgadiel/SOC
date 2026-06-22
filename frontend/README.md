# Sentinel SOC — Security Operations Console

A mock Security Operations Center dashboard built with Next.js 15, Tailwind CSS v4, hand-rolled shadcn/ui-style components, and Recharts. All data is static mock data in `lib/mock-data.ts` — no backend required.

## Getting started

```bash
npm install
npm run dev
```

Open [http://localhost:3000](http://localhost:3000). You'll be redirected to `/login` — any email/password gets you in (it's a demo).

## Pages

| Route | Description |
|---|---|
| `/login` | Split-panel login with live telemetry preview |
| `/dashboard` | KPIs, event volume chart, severity breakdown, active incidents, top attack techniques |
| `/alerts` | Searchable/filterable alert queue with assignment |
| `/incidents` | Incident board filterable by status |
| `/incidents/[id]` | Incident detail — timeline, related alerts, IOCs, MITRE tactics |
| `/ai-investigation` | Chat-style AI copilot for case correlation, with evidence citations and recommended actions |

## Design system

- **Theme**: near-black dark UI (`#080b10`) with a teal/cyan signal accent (`#2dd4c4`)
- **Severity colors**: critical/high/medium/low/info mapped consistently across badges, charts, and the ticker
- **Typography**: IBM Plex Sans (UI) + IBM Plex Mono (IDs, timestamps, technical data), loaded via `next/font/google`
- **Signature element**: a live-feed marquee ticker bar of security events, used across authenticated pages

## Stack

Next.js 15 (App Router) · React 19 · TypeScript · Tailwind CSS v4 · Radix UI primitives · Recharts · lucide-react

## Notes

- Requires network access on first build/dev run to fetch Google Fonts (IBM Plex Sans/Mono). If you're offline, swap the `next/font/google` imports in `app/layout.tsx` for local fonts or system fonts.
- `npm run build` produces a production build; `npm start` serves it.
