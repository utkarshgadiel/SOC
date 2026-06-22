"use client";
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { eventsTimeline } from "@/lib/mock-data";
import { severityColors, gridColor, mutedColor } from "@/components/charts/chart-colors";
import type { EventsTimelinePoint } from "@/lib/api/dashboard";

export function EventsAreaChart({ data = eventsTimeline }: { data?: EventsTimelinePoint[] }) {
  return (
    <ResponsiveContainer width="100%" height={260}>
      <AreaChart data={data} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
        <defs>
          {Object.entries(severityColors).slice(0, 4).map(([key, color]) => (
            <linearGradient id={`fill-${key}`} key={key} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor={color} stopOpacity={0.45} />
              <stop offset="100%" stopColor={color} stopOpacity={0.02} />
            </linearGradient>
          ))}
        </defs>
        <CartesianGrid stroke={gridColor} vertical={false} />
        <XAxis dataKey="hour" stroke={mutedColor} fontSize={11} tickLine={false} axisLine={false} />
        <YAxis stroke={mutedColor} fontSize={11} tickLine={false} axisLine={false} width={28} />
        <Tooltip
          contentStyle={{ background: "#11171f", border: "1px solid #2a3442", borderRadius: 8, fontSize: 12 }}
          labelStyle={{ color: "#dfe7ef" }}
        />
        <Area type="monotone" dataKey="critical" stackId="1" stroke={severityColors.critical} fill="url(#fill-critical)" strokeWidth={1.5} />
        <Area type="monotone" dataKey="high" stackId="1" stroke={severityColors.high} fill="url(#fill-high)" strokeWidth={1.5} />
        <Area type="monotone" dataKey="medium" stackId="1" stroke={severityColors.medium} fill="url(#fill-medium)" strokeWidth={1.5} />
        <Area type="monotone" dataKey="low" stackId="1" stroke={severityColors.low} fill="url(#fill-low)" strokeWidth={1.5} />
      </AreaChart>
    </ResponsiveContainer>
  );
}
