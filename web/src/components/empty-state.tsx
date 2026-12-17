import type * as React from "react";

export function EmptyState({ title, hint, action }: { title: string; hint?: string; action?: React.ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed px-4 py-10 text-center">
      <p className="font-medium text-sm">{title}</p>
      {hint && <p className="text-muted-foreground text-xs">{hint}</p>}
      {action}
    </div>
  );
}
