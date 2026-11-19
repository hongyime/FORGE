"use client";

import * as React from "react";

import { Download } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import type { WorkspaceEntry } from "@/lib/types";

function download(path: string) {
  window.location.assign(`/api/workspace/download?path=${encodeURIComponent(path)}`);
}

export default function OperationsPage() {
  const [path, setPath] = React.useState("");
  const [entries, setEntries] = React.useState<WorkspaceEntry[]>([]);
  const [error, setError] = React.useState("");

  const load = React.useCallback((nextPath = "") => {
    void api
      .workspaceList(nextPath)
      .then((listing) => {
        setPath(listing.path);
        setEntries(listing.entries);
        setError("");
      })
      .catch((cause: Error) => setError(cause.message));
  }, []);
  React.useEffect(() => load(), [load]);

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="font-semibold text-xl tracking-tight">Operations</h1>
        <p className="text-muted-foreground text-sm">Workspace artifacts are available for viewing and export only.</p>
      </div>
      <Card>
        <CardHeader>
          <CardTitle>
            Workspace {path && <span className="font-mono text-muted-foreground text-sm">/{path}</span>}
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-2">
          {error && <p className="text-destructive text-sm">{error}</p>}
          {path && (
            <Button size="sm" variant="outline" onClick={() => load(path.split("/").slice(0, -1).join("/"))}>
              Up
            </Button>
          )}
          {entries.map((entry) => (
            <div key={entry.path} className="flex items-center gap-3 rounded-md border p-3 text-sm">
              <span className="min-w-0 flex-1 truncate">{entry.name}</span>
              {entry.dir ? (
                <Button size="sm" variant="outline" onClick={() => load(entry.path)}>
                  Open
                </Button>
              ) : (
                <Button size="sm" variant="outline" onClick={() => download(entry.path)}>
                  <Download className="size-4" /> Download
                </Button>
              )}
            </div>
          ))}
          {!error && entries.length === 0 && <p className="text-muted-foreground text-sm">No files found.</p>}
        </CardContent>
      </Card>
    </div>
  );
}
