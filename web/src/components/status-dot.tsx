import { cn } from "@/lib/utils";

const statusClasses = {
  ok: "bg-success",
  warn: "bg-warning",
  fail: "bg-destructive",
  idle: "bg-muted-foreground",
} as const;

export type DotStatus = keyof typeof statusClasses;

export function StatusDot({ status, className }: { status: DotStatus; className?: string }) {
  return <span className={cn("inline-block size-1.5 rounded-full", statusClasses[status], className)} />;
}
