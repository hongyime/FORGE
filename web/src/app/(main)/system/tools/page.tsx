"use client";

import * as React from "react";

import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { Tool } from "@/lib/types";

export default function ToolsPage() {
  const [tools, setTools] = React.useState<Tool[]>([]);
  React.useEffect(() => {
    void api
      .tools()
      .then(setTools)
      .catch(() => setTools([]));
  }, []);
  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="font-semibold text-xl tracking-tight">Tools</h1>
        <p className="text-muted-foreground text-sm">Tool configuration is managed through the programmatic API.</p>
      </div>
      <Card>
        <CardHeader>
          <CardTitle>Tool inventory</CardTitle>
        </CardHeader>
        <CardContent className="space-y-2">
          {tools.map((tool) => (
            <div key={tool.key} className="rounded-md border p-3 text-sm">
              <div className="font-medium font-mono">{tool.key}</div>
              <p className="text-muted-foreground text-xs">{tool.description}</p>
            </div>
          ))}
          {tools.length === 0 && <p className="text-muted-foreground text-sm">No tools found.</p>}
        </CardContent>
      </Card>
    </div>
  );
}
