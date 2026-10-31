export type MCPStatusKind = "ok" | "error" | "unknown";
export type MCPStatusTone = "success" | "danger" | "muted";

export interface MCPStatusView {
  status: MCPStatusKind;
  tone: MCPStatusTone;
  toolCount: number;
  errorMessage: string;
}

export interface MCPStatusInput {
  status?: string;
  status_message?: string;
  tools?: string[] | null;
}

const TONE: Record<MCPStatusKind, MCPStatusTone> = {
  ok: "success",
  error: "danger",
  unknown: "muted",
};

export function mcpStatusView(server: MCPStatusInput | null | undefined): MCPStatusView {
  const tools = Array.isArray(server?.tools) ? server.tools : [];
  const kind: MCPStatusKind = server?.status === "ok" || server?.status === "error" ? server.status : "unknown";

  return {
    status: kind,
    tone: TONE[kind],
    toolCount: tools.length,
    errorMessage: kind === "error" ? (server?.status_message ?? "").trim() : "",
  };
}
