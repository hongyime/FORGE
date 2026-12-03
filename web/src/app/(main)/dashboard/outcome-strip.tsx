"use client";

import { useTranslations } from "next-intl";

import { Card, CardContent, CardHeader } from "@/components/ui/card";
import type { Stats } from "@/lib/types";

// The outcome strip surfaces the authenticated GET /api/stats outcome counters.
// decision_source is intentionally not rendered here (design 10). Every field is
// optional, so an older payload or an empty database renders zeros, not an error.

const STATUS_KEYS = ["created", "running", "paused", "done", "failed", "timeout"] as const;
const STATUS_LABEL: Record<(typeof STATUS_KEYS)[number], string> = {
  created: "osCreated",
  running: "osRunning",
  paused: "osPaused",
  done: "osDone",
  failed: "osFailed",
  timeout: "osTimeout",
};

const ADMISSION_KEYS = ["manual", "feed", "endpoint"] as const;
const ADMISSION_LABEL: Record<(typeof ADMISSION_KEYS)[number], string> = {
  manual: "admManual",
  feed: "admFeed",
  endpoint: "admEndpoint",
};

export function OutcomeStrip({ stats }: { stats: Stats | null }) {
  const t = useTranslations("dashboard");
  const byStatus = stats?.tasks_by_status ?? {};
  const admission = stats?.admission_source ?? {};
  const verifier = stats?.verifier_state ?? {};
  const success = stats?.terminal_success ?? 0;
  const backlog = stats?.created_older_than_15m ?? 0;
  const verifierEntries = Object.entries(verifier);

  return (
    <div data-testid="outcome-strip" className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
      <Card className="gap-1">
        <CardHeader className="pb-0">
          <div className="text-2xs text-muted-foreground">{t("outcomeTitle")}</div>
          <div className="font-semibold text-2xl tabular-nums">{Math.round(success * 100)}%</div>
          <div className="text-2xs text-muted-foreground">{t("terminalSuccess")}</div>
        </CardHeader>
      </Card>

      <Card className="gap-1">
        <CardHeader className="pb-0">
          <div className="text-2xs text-muted-foreground">{t("createdOlder15m")}</div>
          <div className="font-semibold text-2xl tabular-nums">{backlog}</div>
        </CardHeader>
      </Card>

      <Card className="gap-1">
        <CardHeader className="pb-0">
          <div className="text-2xs text-muted-foreground">{t("outcomeTasksByStatus")}</div>
        </CardHeader>
        <CardContent className="flex flex-wrap gap-x-2.5 gap-y-0.5 text-2xs">
          {STATUS_KEYS.map((k) => (
            <span key={k} className="text-muted-foreground">
              {t(STATUS_LABEL[k])} <span className="text-foreground tabular-nums">{byStatus[k] ?? 0}</span>
            </span>
          ))}
        </CardContent>
      </Card>

      <Card className="gap-1">
        <CardHeader className="pb-0">
          <div className="text-2xs text-muted-foreground">{t("admissionSource")}</div>
        </CardHeader>
        <CardContent className="flex flex-wrap gap-x-2.5 gap-y-0.5 text-2xs">
          {ADMISSION_KEYS.map((k) => (
            <span key={k} className="text-muted-foreground">
              {t(ADMISSION_LABEL[k])} <span className="text-foreground tabular-nums">{admission[k] ?? 0}</span>
            </span>
          ))}
        </CardContent>
      </Card>

      <Card className="gap-1">
        <CardHeader className="pb-0">
          <div className="text-2xs text-muted-foreground">{t("verifierState")}</div>
        </CardHeader>
        <CardContent className="flex flex-wrap gap-x-2.5 gap-y-0.5 text-2xs">
          {verifierEntries.length === 0 ? (
            <span className="text-foreground tabular-nums">0</span>
          ) : (
            verifierEntries.map(([k, v]) => (
              <span key={k || "blank"} className="text-muted-foreground">
                {k === "" ? t("vsBlank") : k} <span className="text-foreground tabular-nums">{v}</span>
              </span>
            ))
          )}
        </CardContent>
      </Card>
    </div>
  );
}
