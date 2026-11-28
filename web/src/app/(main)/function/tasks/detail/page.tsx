"use client";

import * as React from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { Task } from "@/lib/types";

function TaskDetail() {
  const id = useSearchParams().get("id") ?? "";
  const [task, setTask] = React.useState<Task | null>(null);
  const [error, setError] = React.useState("");
  const [stopping, setStopping] = React.useState(false);

  const load = React.useCallback(() => {
    if (!id) return;
    void api
      .task(id)
      .then(setTask)
      .catch((cause: Error) => setError(cause.message));
  }, [id]);
  React.useEffect(load, [load]);

  async function emergencyStop() {
    if (!window.confirm("Emergency stop will halt new campaign admissions and pause every active task. Continue?"))
      return;
    setStopping(true);
    try {
      const { items } = await api.emergencyStopCampaign();
      const failed = items.filter((item) => !item.ok);
      if (failed.length) setError(`Emergency stop could not pause ${failed.length} task(s)`);
      load();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Unable to stop task");
    } finally {
      setStopping(false);
    }
  }

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div className="flex items-center gap-3">
        <Button asChild variant="outline" size="sm">
          <Link href="/function/tasks">Back to tasks</Link>
        </Button>
        <div>
          <h1 className="font-semibold text-xl tracking-tight">Task</h1>
          <p className="font-mono text-muted-foreground text-xs">{id}</p>
        </div>
      </div>
      {error && <p className="text-destructive text-sm">{error}</p>}
      {task && (
        <Card>
          <CardHeader>
            <CardTitle>{task.name || task.description || task.id}</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3 text-sm">
            <dl className="grid gap-2 sm:grid-cols-2">
              <div>
                <dt className="text-muted-foreground">Status</dt>
                <dd>{task.status}</dd>
              </div>
              <div>
                <dt className="text-muted-foreground">Goal</dt>
                <dd>{task.goal}</dd>
              </div>
            </dl>
            <Button variant="destructive" size="sm" disabled={stopping} onClick={() => void emergencyStop()}>
              {stopping ? "Stopping..." : "Emergency stop all active tasks"}
            </Button>
          </CardContent>
        </Card>
      )}
      {!task && !error && <p className="text-muted-foreground text-sm">Loading task...</p>}
    </div>
  );
}

export default function TaskDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <TaskDetail />
    </React.Suspense>
  );
}
