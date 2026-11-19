"use client";

import * as React from "react";

import Link from "next/link";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { Task } from "@/lib/types";

export default function TasksPage() {
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [error, setError] = React.useState("");

  const load = React.useCallback(() => {
    void api
      .tasks()
      .then((result) => {
        setTasks(result.tasks);
        setError("");
      })
      .catch((cause: Error) => setError(cause.message));
  }, []);

  React.useEffect(load, [load]);

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="font-semibold text-xl tracking-tight">Tasks</h1>
        <p className="text-muted-foreground text-sm">
          Task execution is activated programmatically. This dashboard is read-only.
        </p>
      </div>
      <Card>
        <CardHeader>
          <CardTitle>Task inventory</CardTitle>
          <CardDescription>
            {tasks.length} task{tasks.length === 1 ? "" : "s"}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-2">
          {error && <p className="text-destructive text-sm">{error}</p>}
          {tasks.map((task) => (
            <div key={task.id} className="flex flex-wrap items-center gap-3 rounded-md border p-3 text-sm">
              <Link
                className="min-w-0 flex-1 font-medium hover:underline"
                href={`/function/tasks/detail?id=${encodeURIComponent(task.id)}`}
              >
                {task.name || task.description || task.id}
              </Link>
              <span className="font-mono text-muted-foreground text-xs">{task.id}</span>
              <span className="rounded border px-2 py-0.5 text-xs">{task.status}</span>
            </div>
          ))}
          {!error && tasks.length === 0 && <p className="text-muted-foreground text-sm">No tasks found.</p>}
          <Button variant="outline" size="sm" onClick={load}>
            Refresh
          </Button>
        </CardContent>
      </Card>
    </div>
  );
}
