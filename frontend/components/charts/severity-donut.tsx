"use client";
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from "recharts";
import { severityBreakdown } from "@/lib/mock-data";
import { severityColors } from "@/components/charts/chart-colors";
import type { SeverityBreakdownItem } from "@/lib/api/dashboard";

export function SeverityDonut({ data = severityBreakdown }: { data?: SeverityBreakdownItem[] }) {
  const total = data.reduce((s, d) => s + d.value, 0);
  return (
    <div className="relative">
      <ResponsiveContainer width="100%" height={220}>
        <PieChart>
          <Pie
            data={data}
            dataKey="value"
            nameKey="name"
            innerRadius={62}
            outerRadius={88}
            paddingAngle={3}
            stroke="none"
          >
            {data.map((entry) => (
              <Cell key={entry.key} fill={severityColors[entry.key]} />
            ))}
          </Pie>
          <Tooltip
            contentStyle={{ background: "#11171f", border: "1px solid #2a3442", borderRadius: 8, fontSize: 12 }}
            labelStyle={{ color: "#dfe7ef" }}
          />
        </PieChart>
      </ResponsiveContainer>
      <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
        <span className="font-mono text-2xl font-semibold text-foreground">{total}</span>
        <span className="text-[11px] uppercase tracking-wide text-muted-foreground">open alerts</span>
      </div>
    </div>
  );
}
