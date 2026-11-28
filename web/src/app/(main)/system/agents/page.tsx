"use client";

import * as React from "react";

import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { Agent } from "@/lib/types";

const classLabel: Record<Agent["class"], string> = {
  production: "Production",
  platform: "Platform",
  test: "Test",
};

export default function AgentsPage() {
  const [agents, setAgents] = React.useState<Agent[]>([]);
  React.useEffect(() => {
    void api
      .agents()
      .then(setAgents)
      .catch(() => setAgents([]));
  }, []);
  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="font-semibold text-xl tracking-tight">Agents</h1>
        <p className="text-muted-foreground text-sm">Agent configuration is managed through the programmatic API.</p>
      </div>
      <Card>
        <CardHeader>
          <CardTitle>Agent inventory</CardTitle>
        </CardHeader>
        <CardContent className="space-y-2">
          {agents.map((agent) => (
            <div key={agent.key} className="rounded-md border p-3 text-sm">
              <div className="flex items-center justify-between gap-2">
                <div className="font-medium">{agent.name}</div>
                <span className="rounded border px-2 py-0.5 text-xs text-muted-foreground">
                  {classLabel[agent.class] ?? agent.class}
                </span>
              </div>
              <div className="font-mono text-muted-foreground text-xs">{agent.key}</div>
              <p className="mt-1 text-muted-foreground">{agent.description}</p>
            </div>
          ))}
          {agents.length === 0 && <p className="text-muted-foreground text-sm">No agents found.</p>}
        </CardContent>
      </Card>
    </div>
  );
}
