"use client";

import * as React from "react";

import { CircleCheckIcon, CircleIcon, CircleXIcon, Loader2Icon, RotateCwIcon, WifiOffIcon } from "lucide-react";
import { useTranslations } from "next-intl";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Spinner } from "@/components/ui/spinner";
import { api, sseUrl } from "@/lib/api";
import { MOCK } from "@/lib/mock/enabled";
import type { Activity, ActivityPhase, ActivityStepStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

export const LADDER_PHASES: readonly ActivityPhase[] = [
  "scope",
  "recon",
  "enumerate",
  "vuln",
  "exploit",
  "post",
  "report",
];

export type PhaseViewStatus = "pending" | "active" | "done" | "failed";
export type StepViewStatus = ActivityStepStatus | "unknown";

export interface LadderStepView {
  seq: number;
  tool: string;
  recipeID: string;
  status: StepViewStatus;
  summary: string;
}

export interface LadderPhaseView {
  phase: ActivityPhase;
  status: PhaseViewStatus;
  durationMS?: number;
  evidenceCount?: number;
  steps: LadderStepView[];
}

export type ProgressConnection = "live" | "reconnecting" | "idle" | "error";

function stepStatus(raw: string | undefined): StepViewStatus {
  switch (raw) {
    case "started":
    case "ok":
    case "error":
    case "skipped":
    case "handoff":
      return raw;
    default:
      return "unknown";
  }
}

function isPhase(value: string | undefined): value is ActivityPhase {
  return !!value && (LADDER_PHASES as readonly string[]).includes(value);
}

export function phaseStatus(raw: string | undefined, steps: LadderStepView[]): PhaseViewStatus {
  if (raw === "failed") return "failed";
  if (raw === "done") return "done";
  if (raw === "entered") return "active";
  if (steps.some((step) => step.status === "error")) return "failed";
  if (steps.some((step) => step.status === "started")) return "active";
  return steps.length > 0 ? "done" : "pending";
}

export function ladderFromActivities(items: Activity[]): LadderPhaseView[] {
  const phaseRows = new Map<ActivityPhase, Activity>();
  const steps = new Map<ActivityPhase, LadderStepView[]>();

  for (const item of [...items].sort((a, b) => a.seq - b.seq)) {
    const phase = item.metadata?.phase;
    if (!isPhase(phase)) continue;
    if (item.kind === "phase") {
      phaseRows.set(phase, item);
      continue;
    }
    if (item.kind !== "tool") continue;
    const list = steps.get(phase) ?? [];
    list.push({
      seq: item.seq,
      tool: item.metadata?.tool || item.tool || "",
      recipeID: item.metadata?.recipe_id ?? "",
      status: stepStatus(item.metadata?.status),
      summary: item.summary,
    });
    steps.set(phase, list);
  }

  return LADDER_PHASES.map((phase) => {
    const meta = phaseRows.get(phase)?.metadata;
    const phaseSteps = steps.get(phase) ?? [];
    return {
      phase,
      status: phaseStatus(meta?.status, phaseSteps),
      durationMS: meta?.duration_ms,
      evidenceCount: meta?.evidence_count,
      steps: phaseSteps,
    };
  });
}

export function progressConnection(live: boolean, loaded: boolean, error: string | null): ProgressConnection {
  if (error) return "error";
  if (!loaded) return "idle";
  return live ? "live" : "reconnecting";
}

export function mergeActivities(current: Activity[], incoming: Activity[]): Activity[] {
  if (!incoming.length) return current;
  const bySeq = new Map<number, Activity>();
  for (const item of current) bySeq.set(item.seq, item);
  for (const item of incoming) bySeq.set(item.seq, item);
  return [...bySeq.values()].sort((a, b) => a.seq - b.seq);
}

function fmtDuration(ms: number): string {
  if (ms < 1000) return `${ms}ms`;
  const seconds = Math.round(ms / 1000);
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  return `${minutes}m${String(seconds % 60).padStart(2, "0")}s`;
}

const PHASE_ICON_CLASS: Record<PhaseViewStatus, string> = {
  pending: "text-muted-foreground",
  active: "text-primary",
  done: "text-emerald-600 dark:text-emerald-400",
  failed: "text-destructive",
};

const PHASE_TEXT_CLASS: Record<PhaseViewStatus, string> = {
  pending: "text-muted-foreground",
  active: "text-foreground",
  done: "text-foreground",
  failed: "text-destructive",
};

const PHASE_BADGE_CLASS: Record<PhaseViewStatus, string> = {
  pending: "text-muted-foreground",
  active: "border-primary/50 text-primary",
  done: "border-emerald-500/50 text-emerald-600 dark:text-emerald-400",
  failed: "border-destructive/50 text-destructive",
};

const STEP_DOT_CLASS: Record<StepViewStatus, string> = {
  started: "bg-primary",
  ok: "bg-emerald-500",
  error: "bg-destructive",
  skipped: "bg-muted-foreground/50",
  handoff: "bg-amber-500",
  unknown: "bg-muted-foreground/50",
};

function PhaseIcon({ status }: { status: PhaseViewStatus }) {
  if (status === "active") return <Loader2Icon className="size-4 animate-spin" aria-hidden />;
  if (status === "done") return <CircleCheckIcon className="size-4" aria-hidden />;
  if (status === "failed") return <CircleXIcon className="size-4" aria-hidden />;
  return <CircleIcon className="size-4" aria-hidden />;
}

const PAGE = 500;
const MAX_PAGES = 20;
const FALLBACK_POLL_MS = 2_000;

export function ProgressTab({ taskId, goal }: { taskId: string; goal?: string }) {
  const t = useTranslations("taskDetail.progress");
  const [items, setItems] = React.useState<Activity[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [loaded, setLoaded] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [live, setLive] = React.useState(false);
  const [reload, setReload] = React.useState(0);

  // biome-ignore lint/correctness/useExhaustiveDependencies: reload re-runs the loader for the Retry button.
  React.useEffect(() => {
    let alive = true;
    let source: EventSource | null = null;
    let poll: ReturnType<typeof setInterval> | null = null;
    let cursor = 0;

    const stopPoll = () => {
      if (poll !== null) clearInterval(poll);
      poll = null;
    };
    const pollActivity = async () => {
      try {
        const result = await api.activity(taskId, { since: cursor, limit: PAGE });
        if (!alive) return;
        cursor = Math.max(cursor, result.cursor, ...result.items.map((item) => item.seq));
        setItems((prev) => mergeActivities(prev, result.items));
      } catch {
        // Keep polling: a temporary API failure must not disable the SSE fallback.
      }
    };
    const startPoll = () => {
      if (poll === null) poll = setInterval(() => void pollActivity(), FALLBACK_POLL_MS);
    };
    setItems([]);
    setLoading(true);
    setLoaded(false);
    setError(null);
    setLive(false);

    void (async () => {
      try {
        let since = 0;
        let batch: Activity[] = [];
        for (let page = 0; page < MAX_PAGES; page += 1) {
          const result = await api.activity(taskId, { since, limit: PAGE });
          if (!alive) return;
          batch = batch.concat(result.items);
          cursor = Math.max(cursor, result.cursor, ...result.items.map((item) => item.seq));
          if (result.items.length < PAGE || result.cursor <= since) break;
          since = result.cursor;
        }
        setItems((prev) => mergeActivities(prev, batch));
        setLoaded(true);
        setLoading(false);

        if (MOCK) {
          setLive(true);
          return;
        }
        if (typeof EventSource === "undefined") {
          startPoll();
          return;
        }

        source = new EventSource(
          sseUrl(`/api/exploration/activity/stream?task=${encodeURIComponent(taskId)}&since=${cursor}`),
          { withCredentials: true },
        );
        source.onopen = () => {
          if (alive) {
            stopPoll();
            setLive(true);
          }
        };
        source.onerror = () => {
          if (alive) {
            setLive(false);
            startPoll();
          }
        };
        source.onmessage = (event) => {
          if (!alive) return;
          let row: Activity;
          try {
            row = JSON.parse(event.data) as Activity;
          } catch {
            return;
          }
          cursor = Math.max(cursor, row.seq);
          setItems((prev) => mergeActivities(prev, [row]));
        };
        startPoll();
      } catch (err) {
        if (!alive) return;
        setError((err as Error).message || t("loadFailedFallback"));
        setLoading(false);
      }
    })();

    return () => {
      alive = false;
      stopPoll();
      source?.close();
    };
  }, [taskId, reload, t]);

  const phases = React.useMemo(() => ladderFromActivities(items), [items]);
  const hasActivity = phases.some((phase) => phase.status !== "pending" || phase.steps.length > 0);
  const connection = progressConnection(live, loaded, error);

  if (loading) {
    return (
      <div className="flex items-center gap-2 p-6 text-muted-foreground text-sm">
        <Spinner />
        {t("loading")}
      </div>
    );
  }

  if (error) {
    return (
      <Alert variant="destructive">
        <CircleXIcon />
        <AlertTitle>{t("loadFailedTitle")}</AlertTitle>
        <AlertDescription>{error}</AlertDescription>
        <div className="col-start-2 mt-2">
          <Button size="sm" variant="outline" onClick={() => setReload((value) => value + 1)}>
            <RotateCwIcon data-icon="inline-start" />
            {t("retry")}
          </Button>
        </div>
      </Alert>
    );
  }

  if (!hasActivity) {
    return (
      <Card>
        <CardHeader>
          <CardTitle>{t("emptyTitle")}</CardTitle>
          <CardDescription>{t("emptyDesc")}</CardDescription>
        </CardHeader>
        {goal && (
          <CardContent>
            <p className="text-muted-foreground text-xs">{t("goalHint", { goal })}</p>
          </CardContent>
        )}
      </Card>
    );
  }

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div>
            <CardTitle>{t("title")}</CardTitle>
            <CardDescription>{t("subtitle")}</CardDescription>
          </div>
          {connection === "live" && (
            <Badge variant="outline" className="border-primary/50 text-primary">
              {t("live")}
            </Badge>
          )}
        </div>
      </CardHeader>
      <CardContent className="grid gap-3">
        {connection === "reconnecting" && (
          <div
            className="flex items-center gap-2 rounded-md bg-muted/60 px-3 py-2 text-muted-foreground text-sm"
            role="status"
            aria-live="polite"
          >
            <WifiOffIcon className="size-4" />
            {t("reconnecting")}
          </div>
        )}
        <ol className="flex flex-col" aria-live="polite">
          {phases.map((phase, index) => (
            <li key={phase.phase} className="flex gap-3">
              <div className="flex flex-col items-center">
                <span className={cn("mt-0.5 shrink-0", PHASE_ICON_CLASS[phase.status])}>
                  <PhaseIcon status={phase.status} />
                </span>
                {index < phases.length - 1 && <span className="w-px flex-1 bg-border" />}
              </div>
              <div className="min-w-0 flex-1 pb-5">
                <div className="flex flex-wrap items-center gap-2">
                  <span className={cn("font-medium text-sm", PHASE_TEXT_CLASS[phase.status])}>
                    {t(`phase.${phase.phase}`)}
                  </span>
                  <Badge variant="outline" className={PHASE_BADGE_CLASS[phase.status]}>
                    {t(`status.${phase.status}`)}
                  </Badge>
                  {phase.durationMS !== undefined && (
                    <span className="font-mono text-2xs text-muted-foreground tabular-nums">
                      {fmtDuration(phase.durationMS)}
                    </span>
                  )}
                  {phase.evidenceCount !== undefined && (
                    <span className="text-2xs text-muted-foreground">
                      {t("evidence", { count: phase.evidenceCount })}
                    </span>
                  )}
                </div>
                {phase.steps.length === 0 ? (
                  <p className="mt-1 text-muted-foreground text-xs">
                    {phase.status === "pending" ? t("notStarted") : t("noSteps")}
                  </p>
                ) : (
                  <ul className="mt-1.5 flex flex-col gap-1">
                    {phase.steps.map((step) => (
                      <li key={step.seq} className="flex flex-wrap items-center gap-2 text-xs">
                        <span
                          className={cn("size-1.5 shrink-0 rounded-full", STEP_DOT_CLASS[step.status])}
                          aria-hidden
                        />
                        <span className={cn("font-mono", step.status === "error" && "text-destructive")}>
                          {step.tool || "step"}
                        </span>
                        {step.recipeID && (
                          <code className="rounded bg-muted px-1 text-2xs text-muted-foreground">{step.recipeID}</code>
                        )}
                        <span className="text-muted-foreground">{t(`stepStatus.${step.status}`)}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </li>
          ))}
        </ol>
      </CardContent>
    </Card>
  );
}
