"use client";

import * as React from "react";

import { Download, Folder, RefreshCw, Save, Trash2 } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";

type WorkspaceEntry = { name: string; path: string; dir: boolean; size: number };

async function downloadGraph(format: string) {
  const token = typeof window === "undefined" ? null : localStorage.getItem("forge_token");
  const response = await fetch(`/api/graph/export?format=${encodeURIComponent(format)}`, {
    headers: token ? { Authorization: `Bearer ${token}` } : undefined,
  });
  if (!response.ok) throw new Error(`Graph export failed (${response.status})`);
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = `forge-graph.${format === "json" ? "json" : "csv"}`;
  anchor.click();
  URL.revokeObjectURL(url);
}

export default function OperationsPage() {
  const [path, setPath] = React.useState("");
  const [entries, setEntries] = React.useState<WorkspaceEntry[]>([]);
  const [selected, setSelected] = React.useState("");
  const [content, setContent] = React.useState("");
  const [task, setTask] = React.useState("");
  const [attackPaths, setAttackPaths] = React.useState<string>("");
  const [scopeURL, setScopeURL] = React.useState("");
  const [scopeKey, setScopeKey] = React.useState("");
  const [scopeTargets, setScopeTargets] = React.useState("");
  const [scopeResult, setScopeResult] = React.useState("");
  const [credentialResult, setCredentialResult] = React.useState("");
  const [message, setMessage] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const fileInput = React.useRef<HTMLInputElement>(null);

  const loadWorkspace = React.useCallback(async (nextPath = "") => {
    setBusy(true);
    try {
      const listing = await api.workspaceList(nextPath);
      setPath(listing.path);
      setEntries(listing.entries);
      setMessage("");
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Unable to list workspace");
    } finally {
      setBusy(false);
    }
  }, []);

  React.useEffect(() => {
    void loadWorkspace("");
  }, [loadWorkspace]);

  async function openEntry(entry: WorkspaceEntry) {
    if (entry.dir) {
      await loadWorkspace(entry.path);
      return;
    }
    try {
      const file = await api.workspaceRead(entry.path);
      if (file.binary || file.too_large) {
        setMessage("This file is binary or too large to edit; use the download link.");
        return;
      }
      setSelected(entry.path);
      setContent(file.content ?? "");
      setMessage("");
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Unable to read file");
    }
  }

  async function saveFile() {
    if (!selected) return;
    try {
      await api.workspaceWrite(selected, content);
      setMessage("File saved.");
      await loadWorkspace(path);
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Unable to save file");
    }
  }

  async function downloadFile() {
    if (!selected) return;
    const token = localStorage.getItem("forge_token");
    const response = await fetch(`/api/workspace/download?path=${encodeURIComponent(selected)}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : undefined,
    });
    if (!response.ok) {
      setMessage(`Download failed (${response.status})`);
      return;
    }
    const url = URL.createObjectURL(await response.blob());
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = selected.split("/").pop() ?? "download";
    anchor.click();
    URL.revokeObjectURL(url);
  }

  async function uploadFile(file: File | undefined) {
    if (!file) return;
    try {
      await api.workspaceUpload(path, file);
      setMessage("File uploaded.");
      await loadWorkspace(path);
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Unable to upload file");
    }
  }

  async function runAttackPaths() {
    try {
      const result = await api.attackPaths(task.trim());
      setAttackPaths(JSON.stringify(result, null, 2));
    } catch (error) {
      setAttackPaths(error instanceof Error ? error.message : "Unable to calculate attack paths");
    }
  }

  async function configureScopeSentry() {
    try {
      const result = await api.scopeSentryDatasource(scopeURL, scopeKey);
      setScopeResult(JSON.stringify(result, null, 2));
    } catch (error) {
      setScopeResult(error instanceof Error ? error.message : "Unable to configure ScopeSentry");
    }
  }

  async function runScopeSentrySync() {
    try {
      const result = await api.scopeSentrySync({
        dimension: "project",
        targets: scopeTargets
          .split(/\r?\n/)
          .map((value) => value.trim())
          .filter(Boolean),
        asset_types: ["subdomain", "service", "app"],
        create_company: false,
      });
      setScopeResult(JSON.stringify(result, null, 2));
    } catch (error) {
      setScopeResult(error instanceof Error ? error.message : "Unable to run ScopeSentry sync");
    }
  }

  async function discoverCredentials() {
    try {
      const result = await api.discoverCredentials();
      setCredentialResult(JSON.stringify(result, null, 2));
    } catch (error) {
      setCredentialResult(error instanceof Error ? error.message : "Credential discovery failed");
    }
  }

  return (
    <div className="space-y-6 p-6">
      <div>
        <h1 className="font-semibold text-2xl">Operations</h1>
        <p className="text-muted-foreground text-sm">
          Operator controls for workspace artifacts, graph analysis, synchronization, and guarded credential discovery.
        </p>
      </div>
      {message && <p className="rounded border border-amber-500/40 bg-amber-500/10 p-3 text-sm">{message}</p>}

      <Card>
        <CardHeader>
          <CardTitle>Workspace files</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex items-center gap-2">
            <Input value={path} onChange={(event) => setPath(event.target.value)} placeholder="Workspace path" />
            <Button onClick={() => void loadWorkspace()} disabled={busy}>
              <RefreshCw className="mr-2 size-4" />
              Open
            </Button>
          </div>
          <div className="grid gap-4 lg:grid-cols-2">
            <div className="rounded border p-2">
              {entries.map((entry) => (
                <button
                  key={entry.path}
                  type="button"
                  className="flex w-full items-center gap-2 rounded p-2 text-left hover:bg-muted"
                  onClick={() => void openEntry(entry)}
                >
                  {entry.dir ? <Folder className="size-4" /> : <span className="size-4 text-center">·</span>}
                  <span className="truncate">{entry.name}</span>
                  {!entry.dir && <span className="ml-auto text-muted-foreground text-xs">{entry.size} B</span>}
                </button>
              ))}
              {entries.length === 0 && <p className="p-2 text-muted-foreground text-sm">Directory is empty.</p>}
            </div>
            <div className="space-y-2">
              <Input value={selected} readOnly placeholder="Select a text file" />
              <Textarea
                className="min-h-56 font-mono text-xs"
                value={content}
                onChange={(event) => setContent(event.target.value)}
              />
              <div className="flex gap-2">
                <Button onClick={() => void saveFile()} disabled={!selected}>
                  <Save className="mr-2 size-4" />
                  Save
                </Button>
                {selected && (
                  <Button variant="outline" asChild>
                    <button type="button" onClick={() => void downloadFile()}>
                      <Download className="mr-2 size-4" />
                      Download
                    </button>
                  </Button>
                )}
                {selected && (
                  <Button
                    variant="destructive"
                    onClick={async () => {
                      await api.workspaceDelete(selected);
                      setSelected("");
                      setContent("");
                      await loadWorkspace(path);
                    }}
                  >
                    <Trash2 className="mr-2 size-4" />
                    Delete
                  </Button>
                )}
                <input
                  ref={fileInput}
                  className="hidden"
                  type="file"
                  onChange={(event) => void uploadFile(event.target.files?.[0])}
                />
                <Button variant="outline" onClick={() => fileInput.current?.click()}>
                  Upload
                </Button>
              </div>
            </div>
          </div>
        </CardContent>
      </Card>

      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Tier-zero attack paths</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <Input value={task} onChange={(event) => setTask(event.target.value)} placeholder="Task ID" />
            <Button onClick={() => void runAttackPaths()} disabled={!task.trim()}>
              Calculate paths
            </Button>
            <pre className="max-h-64 overflow-auto rounded bg-muted p-3 text-xs">{attackPaths || "No result yet."}</pre>
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>Graph export</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-wrap gap-2">
            {["json", "neo4j-nodes", "neo4j-edges"].map((format) => (
              <Button key={format} variant="outline" onClick={() => void downloadGraph(format)}>
                <Download className="mr-2 size-4" />
                {format}
              </Button>
            ))}
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>ScopeSentry sync</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="grid gap-2 md:grid-cols-2">
            <Input
              value={scopeURL}
              onChange={(event) => setScopeURL(event.target.value)}
              placeholder="ScopeSentry URL"
            />
            <Input
              type="password"
              value={scopeKey}
              onChange={(event) => setScopeKey(event.target.value)}
              placeholder="API key"
            />
          </div>
          <Button onClick={() => void configureScopeSentry()}>Save data source</Button>
          <Textarea
            value={scopeTargets}
            onChange={(event) => setScopeTargets(event.target.value)}
            placeholder="Project IDs, one per line"
          />
          <Button onClick={() => void runScopeSentrySync()}>Run project sync</Button>
          <pre className="max-h-48 overflow-auto rounded bg-muted p-3 text-xs">
            {scopeResult || "No sync result yet."}
          </pre>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Credential discovery</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <p className="text-muted-foreground text-sm">
            This is gated by the server credential-discovery setting. Raw secrets are never returned to the browser.
          </p>
          <Button onClick={() => void discoverCredentials()}>Run guarded discovery</Button>
          <pre className="max-h-48 overflow-auto rounded bg-muted p-3 text-xs">
            {credentialResult || "No discovery result yet."}
          </pre>
        </CardContent>
      </Card>
    </div>
  );
}
