"use client";

import * as React from "react";

import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { http, sseUrl } from "@/lib/api";

type CaseEvent = {
  id: number;
  time: string;
  worker?: string;
  kind?: string;
  tool?: string;
  summary?: string;
  error?: boolean;
};
type CasePivotItem = { id: number; label: string };
type CasePivot = { type: string; count: number; items: CasePivotItem[] };
type CaseEvidenceFile = { path: string; size: number; sha256: string };
type IOCEvidenceRef = { asset_id?: number; activity_id?: number; file_path?: string };
type IOCNode = { id: string; type: string; value: string; canonical?: string; first_seen?: string; last_seen?: string };
type IOCEdge = { source: string; target: string; relation: string; confidence: number; evidence?: IOCEvidenceRef };
type IOCRejected = { type: string; value: string; reason: string };
type IOCGraph = { nodes: IOCNode[]; edges: IOCEdge[]; rejected?: IOCRejected[]; truncated: boolean };
type CaseWorkspace = {
  task_id: string;
  notes: string;
  notes_updated_at?: string;
  timeline: CaseEvent[];
  has_more: boolean;
  pivots: CasePivot[];
  iocs: { domains: string[]; ips: string[]; hashes: string[] };
  evidence: { files: CaseEvidenceFile[]; total_bytes: number; activity_count: number };
};

function mergeTimeline(current: CaseEvent[], incoming: CaseEvent[]): CaseEvent[] {
  const byID = new Map(current.map((item) => [item.id, item]));
  for (const item of incoming) byID.set(item.id, item);
  return [...byID.values()].sort((a, b) => b.id - a.id);
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="rounded-lg border border-border/60 p-4">
      <h3 className="mb-3 font-semibold text-sm">{title}</h3>
      {children}
    </section>
  );
}

function nodeHref(taskId: string, nodeId: string): string {
  return `/function/tasks/detail?id=${encodeURIComponent(taskId)}&tab=ioc&seed=${encodeURIComponent(nodeId)}`;
}

function evidenceFileHref(taskId: string, path: string): string {
  return `/api/tasks/${encodeURIComponent(taskId)}/evidence/file?path=${encodeURIComponent(path)}`;
}

function evidenceExportHref(taskId: string): string {
  return `/api/tasks/${encodeURIComponent(taskId)}/evidence/export`;
}

function EvidenceCell({ taskId, evidence }: { taskId: string; evidence?: IOCEvidenceRef }) {
  if (!evidence) return <span className="text-muted-foreground">-</span>;
  return (
    <>
      {evidence.file_path ? (
        <a
          href={evidenceFileHref(taskId, evidence.file_path)}
          target="_blank"
          rel="noreferrer"
          className="text-primary underline-offset-4 hover:underline"
          title={evidence.file_path}
        >
          file
        </a>
      ) : null}
      {evidence.activity_id ? (
        <a
          href={`#activity-${evidence.activity_id}`}
          className="text-primary underline-offset-4 hover:underline"
          title={`activity #${evidence.activity_id}`}
        >
          activity
        </a>
      ) : null}
      {evidence.asset_id ? (
        <a
          href={`/function/tasks/detail?id=${encodeURIComponent(taskId)}&tab=assets`}
          className="text-primary underline-offset-4 hover:underline"
          title={`asset #${evidence.asset_id}`}
        >
          asset
        </a>
      ) : null}
    </>
  );
}

export function CaseTab({ taskId }: { taskId: string }) {
  const [data, setData] = React.useState<CaseWorkspace | null>(null);
  const [graph, setGraph] = React.useState<IOCGraph | null>(null);
  const [notes, setNotes] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  const [error, setError] = React.useState("");
  const caseReady = data !== null;
  const latestTimelineID = data?.timeline[0]?.id ?? 0;

  const load = React.useCallback(
    async (before?: number, updateNotes = false) => {
      try {
        const casePath = `/tasks/${encodeURIComponent(taskId)}/case${before ? `?before=${before}` : ""}`;
        const [d, g] = await Promise.all([
          http<CaseWorkspace>(casePath),
          http<IOCGraph>(`/tasks/${encodeURIComponent(taskId)}/ioc-graph`),
        ]);
        setData((current) => {
          if (!current || current.task_id !== d.task_id) return d;
          const timeline = mergeTimeline(current.timeline, d.timeline);
          return before ? { ...d, timeline } : { ...d, timeline, has_more: current.has_more };
        });
        setGraph(g);
        if (updateNotes) setNotes(d.notes ?? "");
        setError("");
      } catch (e) {
        setError(e instanceof Error ? e.message : "failed to load case");
      }
    },
    [taskId],
  );

  React.useEffect(() => {
    void load(undefined, true);
  }, [load]);

  React.useEffect(() => {
    if (!caseReady || typeof EventSource === "undefined") return;
    const source = new EventSource(
      sseUrl(`/api/exploration/activity/stream?task=${encodeURIComponent(taskId)}&since=${latestTimelineID}`),
      {
        withCredentials: true,
      },
    );
    source.onmessage = () => void load();
    return () => source.close();
  }, [caseReady, latestTimelineID, load, taskId]);

  const save = async () => {
    setSaving(true);
    try {
      await http(`/tasks/${encodeURIComponent(taskId)}/case/notes`, {
        method: "PUT",
        body: JSON.stringify({ notes }),
      });
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : "failed to save notes");
    } finally {
      setSaving(false);
    }
  };

  if (error) return <p className="text-destructive text-sm">{error}</p>;
  if (!data) return <p className="text-muted-foreground text-sm">Loading case...</p>;

  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Section title="Case notes">
        <Textarea
          value={notes}
          onChange={(e) => setNotes(e.target.value)}
          rows={8}
          placeholder="Operator notes for this case"
        />
        <div className="mt-2 flex items-center justify-between">
          <span className="text-muted-foreground text-xs">
            {data.notes_updated_at ? `saved ${data.notes_updated_at}` : "not saved yet"}
          </span>
          <Button size="sm" onClick={() => void save()} disabled={saving}>
            {saving ? "Saving..." : "Save notes"}
          </Button>
        </div>
      </Section>

      <Section
        title={`IOCs (${data.iocs.domains.length} domains . ${data.iocs.ips.length} IPs . ${data.iocs.hashes.length} hashes)`}
      >
        <div className="grid gap-2 text-xs">
          <div>
            <div className="mb-1 text-muted-foreground">Domains</div>
            <div className="flex flex-wrap gap-1">
              {data.iocs.domains.slice(0, 60).map((d) => (
                <code key={d} className="rounded bg-muted px-1.5 py-0.5">
                  {d}
                </code>
              ))}
              {data.iocs.domains.length === 0 && <span className="text-muted-foreground">none</span>}
            </div>
          </div>
          <div>
            <div className="mb-1 text-muted-foreground">IPs</div>
            <div className="flex flex-wrap gap-1">
              {data.iocs.ips.slice(0, 60).map((ip) => (
                <code key={ip} className="rounded bg-muted px-1.5 py-0.5">
                  {ip}
                </code>
              ))}
              {data.iocs.ips.length === 0 && <span className="text-muted-foreground">none</span>}
            </div>
          </div>
          <div>
            <div className="mb-1 text-muted-foreground">File hashes</div>
            <div className="flex flex-wrap gap-1">
              {data.iocs.hashes.slice(0, 20).map((h) => (
                <code key={h} className="rounded bg-muted px-1.5 py-0.5">
                  {h.slice(0, 16)}...
                </code>
              ))}
              {data.iocs.hashes.length === 0 && <span className="text-muted-foreground">none</span>}
            </div>
          </div>
        </div>
      </Section>

      <Section title="Pivot table">
        <table className="w-full text-xs">
          <thead>
            <tr className="text-left text-muted-foreground">
              <th className="py-1">Asset type</th>
              <th>Count</th>
              <th>Examples</th>
            </tr>
          </thead>
          <tbody>
            {data.pivots.map((p) => (
              <tr key={p.type} className="border-border/40 border-t align-top">
                <td className="py-1 font-medium">{p.type}</td>
                <td>{p.count}</td>
                <td className="py-1">{p.items.map((i) => i.label || `#${i.id}`).join(", ")}</td>
              </tr>
            ))}
            {data.pivots.length === 0 && (
              <tr>
                <td colSpan={3} className="py-2 text-muted-foreground">
                  no assets yet
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </Section>

      <Section title="Evidence log">
        <div className="mb-3 flex justify-end">
          <Button asChild size="sm" variant="outline">
            <a href={evidenceExportHref(taskId)}>Download evidence ZIP</a>
          </Button>
        </div>
        <table className="w-full text-xs">
          <thead>
            <tr className="text-left text-muted-foreground">
              <th className="py-1">File</th>
              <th>Size</th>
              <th>SHA-256</th>
            </tr>
          </thead>
          <tbody>
            {data.evidence.files.slice(0, 40).map((f) => (
              <tr key={f.path} className="border-border/40 border-t">
                <td className="py-1 font-mono">
                  <a
                    href={evidenceFileHref(taskId, f.path)}
                    target="_blank"
                    rel="noreferrer"
                    className="text-primary underline-offset-4 hover:underline"
                  >
                    {f.path}
                  </a>
                </td>
                <td>{f.size}</td>
                <td className="font-mono">{f.sha256.slice(0, 16)}...</td>
              </tr>
            ))}
            {data.evidence.files.length === 0 && (
              <tr>
                <td colSpan={3} className="py-2 text-muted-foreground">
                  no artifacts yet
                </td>
              </tr>
            )}
          </tbody>
        </table>
        <p className="mt-2 text-muted-foreground text-xs">
          {data.evidence.files.length} files . {data.evidence.total_bytes} bytes . {data.evidence.activity_count}{" "}
          activity rows
        </p>
      </Section>

      <Section title={`Pivot chains (${graph?.edges.length ?? 0} links . ${graph?.nodes.length ?? 0} entities)`}>
        <div className="max-h-80 overflow-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="text-left text-muted-foreground">
                <th className="py-1">Source</th>
                <th>Relation</th>
                <th>Target</th>
                <th>Confidence</th>
                <th>Evidence</th>
              </tr>
            </thead>
            <tbody>
              {(graph?.edges ?? []).slice(0, 200).map((e) => (
                <tr key={`${e.source}-${e.relation}-${e.target}`} className="border-border/40 border-t">
                  <td className="py-1 font-mono">
                    <a href={nodeHref(taskId, e.source)} className="text-primary underline-offset-4 hover:underline">
                      {e.source}
                    </a>
                  </td>
                  <td>{e.relation}</td>
                  <td className="font-mono">
                    <a href={nodeHref(taskId, e.target)} className="text-primary underline-offset-4 hover:underline">
                      {e.target}
                    </a>
                  </td>
                  <td>{e.confidence.toFixed(2)}</td>
                  <td className="flex flex-wrap gap-x-2">
                    <EvidenceCell taskId={taskId} evidence={e.evidence} />
                  </td>
                </tr>
              ))}
              {(graph?.edges.length ?? 0) === 0 && (
                <tr>
                  <td colSpan={5} className="py-2 text-muted-foreground">
                    no correlated entities yet
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
        {(graph?.rejected?.length ?? 0) > 0 && (
          <div className="mt-2 rounded border border-amber-500/30 bg-amber-500/5 p-2">
            <p className="mb-1 font-medium text-2xs text-amber-600">Excluded pivots ({graph?.rejected?.length})</p>
            <ul className="space-y-0.5">
              {graph?.rejected?.map((r) => (
                <li key={`${r.type}:${r.value}`} className="flex items-center gap-2 font-mono text-2xs">
                  <span className="shrink-0 text-muted-foreground">{r.type}</span>
                  <span className="truncate" title={r.value}>
                    {r.value}
                  </span>
                  <span className="shrink-0 text-muted-foreground">{r.reason}</span>
                </li>
              ))}
            </ul>
          </div>
        )}
      </Section>

      <Section title="UTC timeline">
        <div className="max-h-80 overflow-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="text-left text-muted-foreground">
                <th className="py-1">UTC</th>
                <th>Worker</th>
                <th>Kind</th>
                <th>Summary</th>
              </tr>
            </thead>
            <tbody>
              {data.timeline.map((e) => (
                <tr key={e.id} id={`activity-${e.id}`} className="scroll-mt-24 border-border/40 border-t">
                  <td className="py-1 font-mono">{e.time}</td>
                  <td>{e.worker}</td>
                  <td>{e.tool ? `${e.kind ?? ""} . ${e.tool}` : e.kind}</td>
                  <td className={e.error ? "text-destructive" : ""}>{e.summary}</td>
                </tr>
              ))}
              {data.timeline.length === 0 && (
                <tr>
                  <td colSpan={4} className="py-2 text-muted-foreground">
                    no activity yet
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
        {data.has_more && data.timeline.length > 0 && (
          <Button size="sm" variant="outline" className="mt-2" onClick={() => void load(data.timeline.at(-1)?.id)}>
            Load older activity
          </Button>
        )}
      </Section>
    </div>
  );
}
