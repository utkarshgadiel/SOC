"use client";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis, Cell } from "recharts";
import { topAttackTechniques } from "@/lib/mock-data";
import { primaryColor, gridColor, mutedColor } from "@/components/charts/chart-colors";
import type { AttackTechnique } from "@/lib/api/dashboard";

export function AttackBarChart({ data = topAttackTechniques }: { data?: AttackTechnique[] }) {
  return (
    <ResponsiveContainer width="100%" height={260}>
      <BarChart data={data} layout="vertical" margin={{ top: 0, right: 16, left: 0, bottom: 0 }}>
        <CartesianGrid stroke={gridColor} horizontal={false} />
        <XAxis type="number" stroke={mutedColor} fontSize={11} tickLine={false} axisLine={false} />
        <YAxis
          type="category"
          dataKey="name"
          stroke={mutedColor}
          fontSize={11}
          tickLine={false}
          axisLine={false}
          width={150}
        />
        <Tooltip
          contentStyle={{ background: "#11171f", border: "1px solid #2a3442", borderRadius: 8, fontSize: 12 }}
          cursor={{ fill: "rgba(45,212,196,0.06)" }}
        />
        <Bar dataKey="count" radius={[0, 4, 4, 0]} barSize={14}>
          {data.map((_, i) => (
            <Cell key={i} fill={primaryColor} fillOpacity={1 - i * 0.1} />
          ))}
        </Bar>
      </BarChart>
    </ResponsiveContainer>
  );
}
