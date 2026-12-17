import type * as React from "react";

import { cn } from "@/lib/utils";

const toneClasses = {
  default: "text-foreground",
  critical: "text-sev-critical",
  warning: "text-sev-medium",
  success: "text-success",
} as const;

export function KpiStat({
  label,
  value,
  hint,
  tone = "default",
}: {
  label: string;
  value: React.ReactNode;
  hint?: string;
  tone?: keyof typeof toneClasses;
}) {
  return (
    <div className="rounded-md border bg-card px-3 py-2">
      <div className="text-2xs text-muted-foreground uppercase tracking-wide">{label}</div>
      <div className={cn("font-mono font-semibold text-xl tabular-nums", toneClasses[tone])}>{value}</div>
      {hint && <div className="text-2xs text-muted-foreground">{hint}</div>}
    </div>
  );
}
