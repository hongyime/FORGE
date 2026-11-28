"use client";

import * as React from "react";

import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { MCPServer } from "@/lib/types";

export default function MCPPage() {
  const [servers, setServers] = React.useState<MCPServer[]>([]);
  React.useEffect(() => {
    void api
      .mcpServers()
      .then(setServers)
      .catch(() => setServers([]));
  }, []);
  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="font-semibold text-xl tracking-tight">MCP</h1>
        <p className="text-muted-foreground text-sm">MCP configuration and activation are programmatic.</p>
      </div>
      <Card>
        <CardHeader>
          <CardTitle>Server inventory</CardTitle>
        </CardHeader>
        <CardContent className="space-y-2">
          {servers.map((server) => (
            <div key={server.id} className="rounded-md border p-3 text-sm">
              <div className="font-medium">{server.name}</div>
              <div className="text-muted-foreground text-xs">
                {server.transport} . {server.enabled ? "enabled" : "disabled"} . {server.status ?? "unknown"}
              </div>
            </div>
          ))}
          {servers.length === 0 && <p className="text-muted-foreground text-sm">No MCP servers found.</p>}
        </CardContent>
      </Card>
    </div>
  );
}
