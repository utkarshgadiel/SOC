"use client";

import * as React from "react";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import type { IncidentStatus } from "@/lib/mock-data";

const statusOptions: { value: IncidentStatus; label: string }[] = [
  { value: "open", label: "Open" },
  { value: "investigating", label: "Investigating" },
  { value: "contained", label: "Contained" },
  { value: "resolved", label: "Resolved" },
  { value: "closed", label: "Closed" },
];

export function IncidentStatusControl({ status }: { status: IncidentStatus }) {
  const [value, setValue] = React.useState<IncidentStatus>(status);

  return (
    <Select value={value} onValueChange={(v) => setValue(v as IncidentStatus)}>
      <SelectTrigger className="w-[180px]">
        <SelectValue placeholder="Set status" />
      </SelectTrigger>
      <SelectContent>
        {statusOptions.map((opt) => (
          <SelectItem key={opt.value} value={opt.value}>
            {opt.label}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}
