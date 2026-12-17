"use client";

import * as React from "react";

import Link from "next/link";

import { EmptyState } from "@/components/empty-state";
import { PageHeader } from "@/components/page-header";
import { Button } from "@/components/ui/button";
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
    <div className="flex flex-1 flex-col gap-4">
      <PageHeader
        title="Tasks"
        description="Task execution is activated programmatically. This view is read-only."
        actions={
          <Button variant="outline" size="sm" onClick={load}>
            Refresh
          </Button>
        }
      />
      {error && (
        <p className="rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-destructive text-xs">
          {error}
        </p>
      )}
      {!error && tasks.length === 0 ? (
        <EmptyState title="No tasks found" hint="Tasks appear here once a campaign or intake creates them." />
      ) : (
        <div className="overflow-x-auto rounded-md border">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b bg-muted/50 text-left text-2xs text-muted-foreground uppercase tracking-wide">
                <th className="px-3 py-2 font-medium">Task</th>
                <th className="px-3 py-2 font-medium">ID</th>
                <th className="px-3 py-2 font-medium">Status</th>
              </tr>
            </thead>
            <tbody>
              {tasks.map((task) => (
                <tr key={task.id} className="border-b last:border-0 hover:bg-muted/40">
                  <td className="max-w-0 truncate px-3 py-1.5">
                    <Link
                      className="font-medium hover:underline"
                      href={`/function/tasks/detail?id=${encodeURIComponent(task.id)}`}
                    >
                      {task.name || task.description || task.id}
                    </Link>
                  </td>
                  <td className="px-3 py-1.5 font-mono text-muted-foreground text-xs">{task.id}</td>
                  <td className="px-3 py-1.5">
                    <span className="rounded-sm border px-1.5 py-0.5 font-mono text-2xs uppercase">{task.status}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
