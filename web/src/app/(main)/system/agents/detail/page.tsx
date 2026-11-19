"use client";

import * as React from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { Agent } from "@/lib/types";

function AgentDetail() {
  const key = useSearchParams().get("key") ?? "";
  const [agent, setAgent] = React.useState<Agent | null>(null);
  React.useEffect(() => {
    void api.agents().then((agents) => setAgent(agents.find((item) => item.key === key) ?? null));
  }, [key]);
  return (
    <div className="flex flex-1 flex-col gap-4">
      <Button asChild variant="outline" size="sm" className="w-fit">
        <Link href="/system/agents">Back to agents</Link>
      </Button>
      <Card>
        <CardHeader>
          <CardTitle>{agent?.name ?? "Agent"}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-2 text-sm">
          <p className="font-mono text-muted-foreground">{key}</p>
          <p>{agent?.description ?? "Agent not found."}</p>
        </CardContent>
      </Card>
    </div>
  );
}

export default function AgentDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <AgentDetail />
    </React.Suspense>
  );
}
