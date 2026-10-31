// Data-viz palette for the graph surfaces. These are chart/legend colors, kept
// out of the page components so the accent tokens stay the only theme colors.

export const GRAPH_ICON_STROKE = "#fff";
export const GRAPH_MUTED = "#94a3b8";

export const IOC_NODE_COLORS = {
  task: "#64748b",
  domain: "#3b82f6",
  ip: "#0891b2",
  url: "#f43f5e",
  hash: "#8b5cf6",
  tls_cert: "#059669",
  asn: "#d97706",
  org: "#f59e0b",
  registrar: "#6366f1",
  email: "#ec4899",
  account: "#db2777",
  app: "#d946ef",
} as const;

export const IOC_CANVAS = {
  background: "#f8fafc",
  nodeStroke: "#ffffff",
  nodeLabel: "#334155",
  nodeLabelBackground: "rgba(255,255,255,0.8)",
  edgeStroke: "#cbd5e1",
  edgeLabel: "#64748b",
  edgeLabelBackground: "rgba(248,250,252,0.9)",
} as const;

export const COVERAGE_NODE_COLORS = {
  company: "#64748b",
  root_domain: "#6366f1",
  subdomain: "#3b82f6",
  ip: "#0891b2",
  service: "#f59e0b",
  app: "#d946ef",
  endpoint: "#f43f5e",
} as const;

export const COVERAGE_CANVAS = {
  background: "#f0f2f7",
  foldedFill: "#f1f5f9",
  outOfScopeFill: "#e2e8f0",
  untestedFill: "#94a3b8",
  testedStroke: "#0f766e",
  untestedStroke: "#64748b",
  nodeLabel: "#475569",
  nodeLabelBackground: "rgba(255,255,255,0.75)",
  edgeStroke: "#cbd5e1",
} as const;

export const EXPLORE_RELATION_COLORS = {
  spawns: "#10b981",
  derived_from: "#6366f1",
  yields: "#f59e0b",
  proves: "#ef4444",
} as const;

export const EXPLORE_NODE_COLORS = {
  task: "#64748b",
  begin: "#64748b",
  goal: "#10b981",
  hint: "#8b5cf6",
  intent: "#3b82f6",
  fact: "#f59e0b",
  finding: "#f43f5e",
  digest: "#14b8a6",
} as const;

export const GRAPH_CANVAS_CLASS = "!bg-[#f0f2f7] dark:!bg-neutral-950";
