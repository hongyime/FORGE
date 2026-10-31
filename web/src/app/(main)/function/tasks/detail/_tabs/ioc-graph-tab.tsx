"use client";

import * as React from "react";

import type { Graph as G6Graph } from "@antv/g6";
import {
  AtSign,
  Building2,
  FileCode2,
  Fingerprint,
  Globe,
  Link2,
  type LucideIcon,
  Mail,
  Network,
  RefreshCw,
  Server,
  ShieldQuestion,
  Tag,
  UserRound,
} from "lucide-react";
import { useTranslations } from "next-intl";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Sheet, SheetContent, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { api } from "@/lib/api";
import { GRAPH_ICON_STROKE, IOC_CANVAS, IOC_NODE_COLORS } from "@/lib/theme/graph-colors";
import type { IOCGraph, IOCGraphEdge, IOCGraphNode } from "@/lib/types";
import { cn } from "@/lib/utils";

type Kind = IOCGraphNode["type"];

type KindMeta = { icon: LucideIcon; bg: string; hex: string; size: number };

const kindMeta: Record<Kind, KindMeta> = {
  task: { icon: Tag, bg: "bg-slate-500", hex: IOC_NODE_COLORS.task, size: 44 },
  domain: { icon: Globe, bg: "bg-blue-500", hex: IOC_NODE_COLORS.domain, size: 34 },
  ip: { icon: Server, bg: "bg-cyan-600", hex: IOC_NODE_COLORS.ip, size: 30 },
  url: { icon: Link2, bg: "bg-rose-500", hex: IOC_NODE_COLORS.url, size: 26 },
  hash: { icon: Fingerprint, bg: "bg-violet-500", hex: IOC_NODE_COLORS.hash, size: 26 },
  tls_cert: { icon: FileCode2, bg: "bg-emerald-600", hex: IOC_NODE_COLORS.tls_cert, size: 28 },
  asn: { icon: Network, bg: "bg-amber-600", hex: IOC_NODE_COLORS.asn, size: 26 },
  org: { icon: Building2, bg: "bg-amber-500", hex: IOC_NODE_COLORS.org, size: 28 },
  registrar: { icon: ShieldQuestion, bg: "bg-indigo-500", hex: IOC_NODE_COLORS.registrar, size: 26 },
  email: { icon: Mail, bg: "bg-pink-500", hex: IOC_NODE_COLORS.email, size: 26 },
  account: { icon: UserRound, bg: "bg-pink-600", hex: IOC_NODE_COLORS.account, size: 26 },
  app: { icon: AtSign, bg: "bg-fuchsia-500", hex: IOC_NODE_COLORS.app, size: 24 },
};

function svgUri(inner: string): string {
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="${GRAPH_ICON_STROKE}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${inner}</svg>`;
  return `data:image/svg+xml,${encodeURIComponent(svg)}`;
}

const KIND_ICON: Record<Kind, string> = {
  task: svgUri(
    '<path d="M12.586 2.586A2 2 0 0 0 11.172 2H4a2 2 0 0 0-2 2v7.172a2 2 0 0 0 .586 1.414l8.704 8.704a2.426 2.426 0 0 0 3.42 0l6.58-6.58a2.426 2.426 0 0 0 0-3.42z"/><circle cx="7.5" cy="7.5" r=".5"/>',
  ),
  domain: svgUri(
    '<circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/>',
  ),
  ip: svgUri(
    '<rect width="20" height="8" x="2" y="2" rx="2"/><rect width="20" height="8" x="2" y="14" rx="2"/><path d="M6 6h.01"/><path d="M6 18h.01"/>',
  ),
  url: svgUri(
    '<path d="M9 17H7A5 5 0 0 1 7 7h2"/><path d="M15 7h2a5 5 0 1 1 0 10h-2"/><line x1="8" x2="16" y1="12" y2="12"/>',
  ),
  hash: svgUri(
    '<path d="M12 10a2 2 0 0 0-2 2c0 1.02-.1 2.51-.26 4"/><path d="M14 13.12c0 2.38 0 6.38-1 8.88"/><path d="M17.29 21.02c.12-.6.43-2.3.5-3.02"/><path d="M2 12a10 10 0 0 1 18-6"/><path d="M2 16h.01"/><path d="M21.8 16c.2-2 .131-5.354 0-6"/><path d="M5 19.5C5.5 18 6 15 6 12a6 6 0 0 1 .34-2"/><path d="M8.65 22c.21-.66.45-1.32.57-2"/><path d="M9 6.8a6 6 0 0 1 9 5.2v2"/>',
  ),
  tls_cert: svgUri(
    '<path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/><path d="m9 15 2 2 4-4"/>',
  ),
  asn: svgUri(
    '<rect x="16" y="16" width="6" height="6" rx="1"/><rect x="2" y="16" width="6" height="6" rx="1"/><rect x="9" y="2" width="6" height="6" rx="1"/><path d="M5 16v-3a1 1 0 0 1 1-1h12a1 1 0 0 1 1 1v3"/><path d="M12 12V8"/>',
  ),
  org: svgUri(
    '<path d="M10 12h4"/><path d="M10 8h4"/><path d="M14 21v-3a2 2 0 0 0-4 0v3"/><path d="M6 10H4a2 2 0 0 0-2 2v7a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2V9a2 2 0 0 0-2-2h-2"/><path d="M6 21V5a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v16"/>',
  ),
  registrar: svgUri(
    '<circle cx="12" cy="12" r="10"/><path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"/><path d="M12 17h.01"/>',
  ),
  email: svgUri(
    '<rect width="20" height="16" x="2" y="4" rx="2"/><path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7"/>',
  ),
  account: svgUri('<circle cx="12" cy="8" r="5"/><path d="M20 21a8 8 0 0 0-16 0"/>'),
  app: svgUri('<rect x="2" y="4" width="20" height="16" rx="2"/><path d="M10 4v4"/><path d="M2 8h20"/>'),
};

export function metaOf(kind: string): KindMeta {
  return kindMeta[kind as Kind] ?? kindMeta.task;
}

function iconOf(kind: string): string {
  return KIND_ICON[kind as Kind] ?? KIND_ICON.task;
}

export function shortValue(n: IOCGraphNode): string {
  const v = n.value || n.canonical;
  if (n.type === "hash" || n.type === "tls_cert") return v.slice(0, 12);
  return v;
}

export function fmtSeen(value?: string): string {
  if (!value) return "-";
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  return d
    .toISOString()
    .replace("T", " ")
    .replace(/\.\d{3}Z$/, "Z");
}

export function IOCGraphTab({ taskId, initialSeed = "" }: { taskId: string; initialSeed?: string }) {
  const t = useTranslations("iocGraph");
  const containerRef = React.useRef<HTMLDivElement>(null);
  const graphRef = React.useRef<G6Graph | null>(null);
  const [data, setData] = React.useState<IOCGraph | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const [selected, setSelected] = React.useState<IOCGraphNode | null>(null);
  const [seed, setSeed] = React.useState(initialSeed);

  const load = React.useCallback(
    async (nextSeed: string) => {
      setLoading(true);
      setError("");
      try {
        const g = await api.taskIOCGraph(taskId, nextSeed);
        setData(g);
      } catch (e) {
        setError((e as Error).message);
      } finally {
        setLoading(false);
      }
    },
    [taskId],
  );

  React.useEffect(() => {
    void load(initialSeed);
  }, [load, initialSeed]);

  const nodes = React.useMemo(() => data?.nodes ?? [], [data]);
  const edges = React.useMemo(() => data?.edges ?? [], [data]);

  const dataRef = React.useRef<IOCGraph>({ task_id: taskId, nodes: [], edges: [], rejected: [], truncated: false });
  dataRef.current = data ?? dataRef.current;

  React.useEffect(() => {
    let destroyed = false;
    let graph: G6Graph | null = null;
    void (async () => {
      const { Graph } = await import("@antv/g6");
      if (destroyed || !containerRef.current) return;
      graph = new Graph({
        container: containerRef.current,
        autoResize: true,
        autoFit: "view",
        background: IOC_CANVAS.background,
        node: {
          style: {
            size: (d: unknown) => metaOf(nd(d).type).size,
            fill: (d: unknown) => metaOf(nd(d).type).hex,
            stroke: IOC_CANVAS.nodeStroke,
            lineWidth: 1.5,
            iconSrc: (d: unknown) => iconOf(nd(d).type),
            iconWidth: (d: unknown) => Math.max(12, metaOf(nd(d).type).size * 0.55),
            iconHeight: (d: unknown) => Math.max(12, metaOf(nd(d).type).size * 0.55),
            labelText: (d: unknown) => shortValue(nd(d)),
            labelFontSize: 10,
            labelPlacement: "bottom",
            labelFill: IOC_CANVAS.nodeLabel,
            labelBackground: true,
            labelBackgroundFill: IOC_CANVAS.nodeLabelBackground,
            labelBackgroundRadius: 3,
            labelPadding: [1, 3],
          },
        },
        edge: {
          style: {
            stroke: IOC_CANVAS.edgeStroke,
            lineWidth: (e: unknown) => (ed(e).confidence >= 0.95 ? 2 : 1),
            endArrow: true,
            labelText: (e: unknown) => `${ed(e).relation} ${Math.round(ed(e).confidence * 100)}%`,
            labelFontSize: 9,
            labelFill: IOC_CANVAS.edgeLabel,
            labelBackground: true,
            labelBackgroundFill: IOC_CANVAS.edgeLabelBackground,
            labelPadding: [0, 2],
          },
        },
        layout: {
          type: "d3-force",
          collide: { radius: (d: unknown) => metaOf(nd(d).type).size + 12 },
          link: { distance: (e: unknown) => (ed(e).relation === "observed_in" ? 90 : 60) },
          manyBody: { strength: (d: unknown) => (nd(d).type === "task" ? -400 : -180) },
        },
        behaviors: ["drag-element-force", "drag-canvas", "zoom-canvas"],
      });
      graph.on("node:click", (evt: unknown) => {
        const id = (evt as { target?: { id?: string } }).target?.id;
        if (!id) return;
        const found = dataRef.current.nodes.find((n) => n.id === id);
        if (found) setSelected(found);
      });
      graphRef.current = graph;
      applyData(graph, dataRef.current);
    })();
    return () => {
      destroyed = true;
      try {
        graph?.stopLayout();
      } catch {
        /* graph may already be torn down */
      }
      graph?.destroy();
      graphRef.current = null;
    };
  }, []);

  React.useEffect(() => {
    if (graphRef.current && data) applyData(graphRef.current, data);
  }, [data]);

  const pivot = React.useCallback(
    (node: IOCGraphNode) => {
      setSeed(node.id);
      setSelected(null);
      void load(node.id);
    },
    [load],
  );

  const reset = React.useCallback(() => {
    setSeed("");
    void load("");
  }, [load]);

  const SelectedIcon = selected ? metaOf(selected.type).icon : null;

  const counts = React.useMemo(() => {
    const m = new Map<string, number>();
    for (const n of nodes) m.set(n.type, (m.get(n.type) ?? 0) + 1);
    return m;
  }, [nodes]);

  return (
    <div className="relative h-[70vh] min-h-[420px] w-full">
      <div ref={containerRef} className="h-full w-full rounded-lg border" />

      <div className="pointer-events-auto absolute top-3 left-3 flex max-w-[320px] flex-col gap-2 rounded-lg border bg-card/95 p-3 text-xs shadow-sm backdrop-blur">
        <div className="flex items-center justify-between gap-2">
          <span className="font-medium">{t("legend")}</span>
          <Button
            size="icon-sm"
            variant="ghost"
            onClick={() => void load(seed)}
            aria-label={t("reload")}
            title={t("reload")}
          >
            <RefreshCw className={cn("size-3.5", loading && "animate-spin")} />
          </Button>
        </div>
        <div className="flex max-h-40 flex-wrap gap-1.5 overflow-auto">
          {[...counts.entries()].map(([kind, count]) => {
            const meta = metaOf(kind);
            const Icon = meta.icon;
            return (
              <span key={kind} className="flex items-center gap-1 rounded border px-1.5 py-0.5">
                <span className={cn("flex size-4 items-center justify-center rounded", meta.bg)}>
                  <Icon className="size-2.5 text-white" />
                </span>
                <span className="text-muted-foreground">{t(`kind.${kind}`)}</span>
                <span className="tabular-nums">{count}</span>
              </span>
            );
          })}
        </div>
        {seed && (
          <div className="flex items-center justify-between gap-2 border-t pt-2">
            <span className="truncate font-mono text-2xs" title={seed}>
              {t("pivotOn", { seed })}
            </span>
            <Button size="sm" variant="outline" onClick={reset}>
              {t("resetPivot")}
            </Button>
          </div>
        )}
        {data?.truncated && <span className="text-amber-600">{t("truncated")}</span>}
        {(data?.rejected.length ?? 0) > 0 && (
          <details className="border-t pt-2">
            <summary className="cursor-pointer font-medium">
              {t("rejectedTitle", { count: data?.rejected.length ?? 0 })}
            </summary>
            <ul className="mt-1 max-h-32 space-y-1 overflow-auto">
              {data?.rejected.map((r) => (
                <li key={`${r.type}:${r.value}`} className="flex items-start gap-1.5">
                  <Badge variant="outline" className="shrink-0 text-2xs">
                    {r.type}
                  </Badge>
                  <span className="min-w-0 flex-1 truncate font-mono text-2xs" title={r.value}>
                    {r.value}
                  </span>
                  <span className="shrink-0 text-2xs text-muted-foreground">{r.reason}</span>
                </li>
              ))}
            </ul>
          </details>
        )}
      </div>

      {!loading && !error && nodes.length === 0 && (
        <div className="pointer-events-none absolute inset-0 flex items-center justify-center">
          <div className="rounded-lg border bg-card/95 px-6 py-4 text-center shadow-sm">
            <p className="font-medium text-sm">{t("empty")}</p>
            <p className="mt-1 max-w-sm text-muted-foreground text-xs">{t("emptyHint")}</p>
          </div>
        </div>
      )}
      {error && (
        <div className="absolute inset-x-6 top-6 rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-destructive text-sm">
          {t("error", { error })}
        </div>
      )}
      {loading && (
        <div className="absolute inset-x-0 bottom-3 flex justify-center">
          <span className="rounded-full border bg-card/95 px-3 py-1 text-xs shadow-sm">{t("loading")}</span>
        </div>
      )}

      <Sheet open={selected !== null} onOpenChange={(open) => !open && setSelected(null)}>
        <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 data-[side=right]:sm:max-w-md">
          {selected && (
            <>
              <SheetHeader className="border-b p-4">
                <div className="flex items-center gap-2.5 pr-8">
                  <span
                    className={cn(
                      "flex size-8 shrink-0 items-center justify-center rounded-lg",
                      metaOf(selected.type).bg,
                    )}
                  >
                    <span className="text-white">{SelectedIcon && <SelectedIcon className="size-4" />}</span>
                  </span>
                  <div className="min-w-0">
                    <SheetTitle className="leading-tight">{t(`kind.${selected.type}`)}</SheetTitle>
                    <span className="block truncate font-mono text-muted-foreground text-xs" title={selected.value}>
                      {selected.value}
                    </span>
                  </div>
                </div>
              </SheetHeader>
              <ScrollArea className="min-h-0 flex-1">
                <div className="flex w-full min-w-0 flex-col gap-3 p-4">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-muted-foreground text-xs">{t("sheet.canonical")}</span>
                    <span className="truncate font-mono text-xs" title={selected.canonical}>
                      {selected.canonical}
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-muted-foreground text-xs">{t("sheet.firstSeen")}</span>
                    <span className="font-mono text-xs">{fmtSeen(selected.first_seen)}</span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-muted-foreground text-xs">{t("sheet.lastSeen")}</span>
                    <span className="font-mono text-xs">{fmtSeen(selected.last_seen)}</span>
                  </div>
                  {selected.source && (
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-muted-foreground text-xs">{t("sheet.source")}</span>
                      <Badge variant="outline" className="text-2xs">
                        {selected.source}
                      </Badge>
                    </div>
                  )}
                  <EvidenceLinks
                    taskId={taskId}
                    edges={edges.filter((e) => e.source === selected.id || e.target === selected.id)}
                  />
                  {selected.attrs && Object.keys(selected.attrs).length > 0 && (
                    <section className="border-t pt-3">
                      <h4 className="mb-1 font-medium text-muted-foreground text-xs">{t("sheet.attrs")}</h4>
                      <pre className="max-w-full overflow-hidden whitespace-pre-wrap break-all rounded-md border bg-muted/50 p-2 font-mono text-2xs">
                        {JSON.stringify(selected.attrs, null, 2)}
                      </pre>
                    </section>
                  )}
                  <Button className="mt-1 w-full" variant="outline" onClick={() => pivot(selected)}>
                    {t("pivot")}
                  </Button>
                  <p className="text-2xs text-muted-foreground">{t("pivotHint")}</p>
                </div>
              </ScrollArea>
            </>
          )}
        </SheetContent>
      </Sheet>
    </div>
  );
}

function EvidenceLinks({ taskId, edges }: { taskId: string; edges: IOCGraphEdge[] }) {
  const t = useTranslations("iocGraph");
  const seen = new Set<string>();
  const links: React.ReactNode[] = [];
  for (const e of edges) {
    const ev = e.evidence;
    if (!ev) continue;
    if (ev.file_path) {
      const key = `file:${ev.file_path}`;
      if (!seen.has(key)) {
        seen.add(key);
        links.push(
          <a
            key={key}
            href={`/api/tasks/${encodeURIComponent(taskId)}/evidence/file?path=${encodeURIComponent(ev.file_path)}`}
            target="_blank"
            rel="noreferrer"
            className="text-primary underline-offset-4 hover:underline"
          >
            {t("sheet.openEvidence", { path: ev.file_path })}
          </a>,
        );
      }
    }
    if (ev.activity_id) {
      const key = `activity:${ev.activity_id}`;
      if (!seen.has(key)) {
        seen.add(key);
        links.push(
          <a
            key={key}
            href={`/function/tasks/detail?id=${encodeURIComponent(taskId)}&tab=case#activity-${ev.activity_id}`}
            className="text-primary underline-offset-4 hover:underline"
          >
            {t("sheet.openActivity", { id: ev.activity_id })}
          </a>,
        );
      }
    }
    if (ev.asset_id) {
      const key = `asset:${ev.asset_id}`;
      if (!seen.has(key)) {
        seen.add(key);
        links.push(
          <a
            key={key}
            href={`/function/tasks/detail?id=${encodeURIComponent(taskId)}&tab=assets`}
            className="text-primary underline-offset-4 hover:underline"
          >
            {t("sheet.openAsset", { id: ev.asset_id })}
          </a>,
        );
      }
    }
    if (links.length >= 8) break;
  }
  if (links.length === 0) {
    return (
      <section className="border-t pt-3">
        <h4 className="mb-1 font-medium text-muted-foreground text-xs">{t("sheet.evidence")}</h4>
        <p className="text-muted-foreground text-xs">{t("sheet.noEvidence")}</p>
      </section>
    );
  }
  return (
    <section className="flex flex-col gap-1 border-t pt-3">
      <h4 className="mb-1 font-medium text-muted-foreground text-xs">{t("sheet.evidence")}</h4>
      {links}
    </section>
  );
}

function nd(d: unknown): IOCGraphNode {
  const item = d as { data?: IOCGraphNode };
  return item.data ?? (d as IOCGraphNode);
}

function ed(e: unknown): IOCGraphEdge {
  const item = e as { data?: IOCGraphEdge };
  return item.data ?? (e as IOCGraphEdge);
}

function applyData(graph: G6Graph, data: IOCGraph) {
  const nodes = data.nodes.map((n) => ({ id: n.id, data: n }));
  const edges = data.edges.map((e) => ({
    id: `${e.source}|${e.relation}|${e.target}`,
    source: e.source,
    target: e.target,
    data: e,
  }));
  graph.setData({ nodes, edges } as unknown as Parameters<G6Graph["setData"]>[0]);
  void graph.render().catch(() => undefined);
}
