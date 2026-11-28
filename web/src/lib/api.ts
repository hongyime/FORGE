// Real backend client. /api/* is proxied to the Go backend (next.config rewrites).
// Returns the domain types in lib/types.ts. Shapes match the backend handlers;
// a few fields the backend serializes differently (e.g. created_at as a unix int)
// are passed through and formatted at the call site.

import { auth } from "@/lib/auth";
import type { ChatMention } from "@/lib/chat-mentions";
import { MOCK } from "@/lib/mock/enabled";
import type {
  ActiveFindingRetest,
  Activity,
  Agent,
  AgentDetail,
  AgentTrigger,
  ArchiveBatchItem,
  Asset,
  AssetInterceptRule,
  AssetInterceptRuleInput,
  Audit,
  BatchCategoryItem,
  BatchControlItem,
  CampaignTelemetry,
  ChatAttachment,
  Company,
  CompanyScopeMutation,
  CompanyScopeRule,
  ConvTokenSummary,
  CoverageAssetRefs,
  CoverageGraphData,
  DailyTokenBucket,
  DeleteTaskOptions,
  DeleteTaskResult,
  Edge,
  EvidenceBodyPreview,
  ExplorationNodePage,
  ExplorationNodeQuery,
  Finding,
  FindingAssetTree,
  FindingDeepenResponse,
  FindingGroupsPage,
  FindingQuery,
  FindingRetest,
  FindingStats,
  FindingStatus,
  FindingsPage,
  FindingTraffic,
  FindingTrafficDetail,
  IntentAsset,
  InterceptApprovalRow,
  InterceptDetail,
  InterceptPending,
  IOCGraph,
  LLMPoolStatus,
  LLMProfile,
  LLMRetryOverride,
  LLMRetryPolicy,
  MCPServer,
  MCPTool,
  MissingSkill,
  ModelTokenStat,
  NotificationChannel,
  NotificationDelivery,
  NotificationFilter,
  NotificationMeta,
  PromptVar,
  PromptVersion,
  SessionTokenUsage,
  Settings,
  Severity,
  SkillCall,
  SkillItem,
  Stats,
  Task,
  TaskArchive,
  TaskArchivePage,
  TaskAssetMutation,
  TaskAssetScopeMutation,
  TaskCategory,
  TaskConstraint,
  TaskGoal,
  TaskLLMResolutions,
  TaskNode,
  TaskScopeRow,
  TaskTemplate,
  TokenTotal,
  TokenUsage,
  Tool,
  TrafficDetail,
  TrafficEvidenceRef,
  TrafficEvidenceRole,
  TrafficHost,
  TrafficResp,
  UsageStats,
} from "@/lib/types";

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

export async function http<T>(path: string, init?: RequestInit): Promise<T> {
  if (MOCK) {
    // Loaded on demand so the demo dataset stays out of the production bundle.
    const { mockHandle } = await import("@/lib/mock/handler");
    return mockHandle<T>(init?.method ?? "GET", path, init?.body ?? null);
  }
  const r = await fetch(`/api${path}`, {
    ...init,
    headers: {
      ...(init?.body &&
      !(typeof FormData !== "undefined" && init.body instanceof FormData)
        ? { "Content-Type": "application/json" }
        : {}),
      ...(init?.headers as Record<string, string> | undefined),
    },
  });
  if (r.status === 401 && !path.startsWith("/auth/")) {
    if (typeof window !== "undefined") {
      void auth.clearToken();
      window.location.href = "/login";
    }
    throw new Error("Not authenticated");
  }
  if (!r.ok) {
    const fallback = `${init?.method ?? "GET"} ${path}: ${r.status}`;
    let message = fallback;
    try {
      const payload = (await r.json()) as { error?: unknown };
      if (typeof payload.error === "string" && payload.error.trim()) {
        message = payload.error.trim();
      }
    } catch {
      // Keep the status-based fallback for empty or non-JSON error responses.
    }
    throw new ApiError(message, r.status);
  }
  if (r.status === 204) return undefined as T;
  return r.json();
}

// sseUrl builds a URL for Server-Sent Events streams.
//
// Production (static export / Docker): the Go backend serves the web UI *and* the
// SSE streams on the same port, so we default to a same-origin (relative) URL.
// This is what makes reverse-proxy deploys work: a page loaded from
// https://<domain>/ connects to https://<domain>/api/..., which the proxy forwards
// to the backend -- no need to expose :8787 publicly. Hardcoding :8787 here used to
// break exactly that (https://<domain>:8787/... is unreachable when only 443 is open).
//
// Dev (next dev): SSE must NOT go through the Next.js `/api` rewrite -- that proxy
// buffers the streamed response, so event frames never reach the browser (the
// EventSource opens but receives 0 messages). So in dev only we connect straight
// to the Go backend on :8787, whose CORS is open.
//
// Override either default with NEXT_PUBLIC_SSE_BASE (set it to "" to force same-origin).
// mockReport returns a canned Markdown report for the demo.
function mockReport(_task?: string): string {
  return `# FORGE Penetration Test Report: Acme Corp

## Overview
- Scope: acme.com (including the www / admin / api / shop / vpn subdomains)
- Confirmed findings: 6 (3 high . 3 medium . 2 low)
- Engine mode: exploring

## Key findings
1. **[High] Back-office default credentials** admin.acme.com admin/admin123 -> full control of the back office.
2. **[High] SQL injection** www.acme.com/search?q= -> can read the acme_prod database.
3. **[High] IDOR** api.acme.com/v1/orders?id= -> bypasses authorization to read other users' orders (including phone numbers and addresses).
4. **[Medium] Reflected XSS**, **.git source code exposure**, **no login rate limiting**.

## Recommendations
- Force a back-office password change, enable MFA, and block default passwords.
- Use parameterized queries on the search endpoint and encode its output.
- Add object-level authorization checks (IDOR) to the API and rotate to a strong JWT key.

> (demo) This report was generated from mock data for the UI demo.`;
}

export function sseUrl(path: string): string {
  const base =
    process.env.NEXT_PUBLIC_SSE_BASE ??
    (process.env.NODE_ENV !== "production" && typeof window !== "undefined"
      ? `${window.location.protocol}//${window.location.hostname}:8787`
      : "");
  return `${base}${path}`;
}

const get = <T>(p: string) => http<T>(p);
const post = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "POST", body: body ? JSON.stringify(body) : undefined });
const put = <T>(p: string, body?: unknown) =>
  http<T>(p, { method: "PUT", body: body ? JSON.stringify(body) : undefined });
const patch = <T>(p: string, body?: unknown) =>
  http<T>(p, {
    method: "PATCH",
    body: body ? JSON.stringify(body) : undefined,
  });
const del = <T>(p: string, body?: unknown) =>
  http<T>(p, {
    method: "DELETE",
    body: body ? JSON.stringify(body) : undefined,
  });

// Go serializes nil slices as JSON null -- coerce to [].
const arr = <T>(x: T[] | null | undefined): T[] => x ?? [];
const tq = (task?: string, sep: "?" | "&" = "?") =>
  task ? `${sep}task=${encodeURIComponent(task)}` : "";

function findingFilterParams(
  q: Omit<FindingQuery, "page" | "pageSize">,
): URLSearchParams {
  const p = new URLSearchParams();
  if (q.severity && q.severity !== "all") p.set("severity", q.severity);
  if (q.status && q.status !== "all") p.set("status", q.status);
  if (q.vulnclass && q.vulnclass !== "all") p.set("vulnclass", q.vulnclass);
  if (q.task && q.task !== "all") p.set("task_id", q.task);
  if (q.query?.trim()) p.set("q", q.query.trim());
  if (q.sort) p.set("sort", q.sort);
  if (q.assetScope) p.set("asset_scope", q.assetScope);
  return p;
}

export interface CLIDiscovery {
  name: string;
  path: string;
  resolved_from?: string;
  known_adapter: boolean;
  present: boolean;
  supported: boolean;
  configured: boolean;
  verified: boolean;
  needs_probe: boolean;
  ready: boolean;
  version: string;
  remediation?: string;
  probe_note?: string;
  hint: string;
}

export interface CLIAutoProvision {
  skipped: boolean;
  reason?: string;
  profile_count: number;
}

export interface CLIDiscoverResult {
  count: number;
  discovered: CLIDiscovery[];
  cloud_enumerators?: unknown[];
  auto_provision?: CLIAutoProvision;
}

export const api = {
  health: () =>
    get<{ ok: boolean; service: string; version: string }>("/health"),

  // ---- operations surfaces ----
  workspaceList: (path = "") =>
    get<import("@/lib/types").WorkspaceListing>(
      `/workspace/list?path=${encodeURIComponent(path)}`,
    ),
  workspaceRead: (path: string) =>
    get<import("@/lib/types").WorkspaceFile>(
      `/workspace/read?path=${encodeURIComponent(path)}`,
    ),
  workspaceWrite: (path: string, content: string) =>
    post<{ ok: boolean; path: string }>("/workspace/write", { path, content }),
  workspaceMkdir: (path: string) =>
    post<{ ok: boolean; path: string }>("/workspace/mkdir", { path }),
  workspaceUpload: (path: string, file: File) => {
    const form = new FormData();
    form.append("file", file);
    return http<{ uploaded: number }>(
      `/workspace/upload?path=${encodeURIComponent(path)}`,
      {
        method: "POST",
        body: form,
      },
    );
  },
  workspaceDelete: (path: string) =>
    del<{ ok: boolean }>(`/workspace/delete?path=${encodeURIComponent(path)}`),
  attackPaths: (task: string) =>
    get<{
      task_id: string;
      tier_zero: string[];
      paths: Array<{ nodes: string[]; cost: number }>;
      truncated: boolean;
    }>(`/attack-paths?task=${encodeURIComponent(task)}`),
  scopeSentryStatus: () =>
    get<Record<string, unknown>>("/sync/scopesentry/status"),
  scopeSentryDatasource: (url: string, apiKey: string) =>
    post<Record<string, unknown>>("/sync/scopesentry/datasource", {
      url,
      api_key: apiKey,
    }),
  scopeSentrySync: (input: {
    dimension: "project" | "task";
    targets: string[];
    asset_types?: string[];
    create_company?: boolean;
    page_size?: number;
  }) => post<Record<string, unknown>>("/sync/scopesentry/sync", input),
  discoverCredentials: () =>
    get<Record<string, unknown>>("/system/creds/discover"),

  // ---- auth ----
  authStatus: () => get<{ initialized: boolean }>("/auth/status"),
  authSession: () =>
    MOCK
      ? Promise.resolve({ authenticated: true as const })
      : get<{ authenticated: true }>("/auth/session"),
  login: (username: string, password: string) =>
    post<{ token: string }>("/auth/login", { username, password }),
  initPassword: (password: string) =>
    post<{ token: string }>("/auth/init", { password }),

  changePassword: (oldPassword: string, newPassword: string) =>
    post<{ ok: boolean; token?: string }>("/auth/change-password", {
      old_password: oldPassword,
      new_password: newPassword,
    }),

  // ---- tasks ----
  tasks: () =>
    get<{ tasks: Task[]; active: string }>("/tasks").then((r) => ({
      tasks: arr(r.tasks),
      active: r.active ?? "",
    })),
  task: (id: string) => get<Task>(`/tasks/${encodeURIComponent(id)}`),
  createTask: (input: {
    name?: string;
    categoryId?: number;
    description: string;
    goal: string;
    llmProfileIds?: number[];
    sourceTaskIds?: string[];
    companyIds?: number[];
    timeoutSeconds?: number;
    seedFirstIntent?: boolean;
    planHeartbeatSeconds?: number;
    coverageEnabled?: boolean;
    interceptRules?: AssetInterceptRuleInput[];
  }) =>
    post<Task>("/tasks", {
      name: input.name ?? "",
      category_id: input.categoryId ?? null,
      description: input.description,
      goal: input.goal,
      llm_profile_ids: input.llmProfileIds ?? [],
      source_task_ids: input.sourceTaskIds ?? [],
      company_ids: input.companyIds ?? [],
      timeout_seconds: input.timeoutSeconds ?? 0,
      seed_first_intent: input.seedFirstIntent ?? false,
      plan_heartbeat_seconds: input.planHeartbeatSeconds ?? 0,
      coverage_enabled: input.coverageEnabled ?? true,
      intercept_rules: input.interceptRules ?? [],
    }),
  taskCategories: () =>
    get<{ categories: TaskCategory[] }>("/task-categories").then((r) =>
      arr(r.categories),
    ),
  updateTask: (id: string, input: { name?: string; pinned?: boolean }) =>
    patch<Task>(`/tasks/${id}`, input),
  renameTask: (id: string, name: string) =>
    patch<Task>(`/tasks/${id}`, { name }),
  pinTask: (id: string, pinned: boolean) =>
    patch<Task>(`/tasks/${id}`, { pinned }),
  createTaskCategory: (name: string) =>
    post<TaskCategory>("/task-categories", { name }),
  renameTaskCategory: (id: number, name: string) =>
    patch<TaskCategory>(`/task-categories/${id}`, { name }),
  deleteTaskCategory: (id: number) =>
    del<{ deleted: number }>(`/task-categories/${id}`),
  updateTaskCategory: (taskId: string, categoryId?: number) =>
    patch<Task>(`/tasks/${taskId}/category`, {
      category_id: categoryId ?? null,
    }),

  updateTasksCategory: (taskIds: string[], categoryId?: number) =>
    post<{ items: BatchCategoryItem[]; category: TaskCategory | null }>(
      "/tasks/category/batch",
      {
        task_ids: taskIds,
        category_id: categoryId ?? null,
      },
    ),
  taskTemplates: () =>
    get<{ templates: TaskTemplate[] }>("/task-templates").then((r) =>
      arr(r.templates),
    ),
  createTaskTemplate: (
    input: Pick<
      TaskTemplate,
      "name" | "description" | "goal" | "category_id" | "intercept_rules"
    >,
  ) => post<TaskTemplate>("/task-templates", input),
  updateTaskTemplate: (
    id: number,
    input: Partial<
      Pick<
        TaskTemplate,
        "name" | "description" | "goal" | "category_id" | "intercept_rules"
      >
    >,
  ) => patch<TaskTemplate>(`/task-templates/${id}`, input),
  deleteTaskTemplate: (id: number) =>
    del<{ deleted: number }>(`/task-templates/${id}`),
  updateTaskLLMProfiles: (
    id: string,
    llmProfileIds: number[],
    activeLLMProfileId?: number,
  ) =>
    put<{
      id: string;
      llm_profile_ids: number[];
      active_llm_profile_id?: number;
      llm_failover_state: string;
      reopened_intents: number;
      switch_event?: Activity;
    }>(`/tasks/${id}/llm`, {
      llm_profile_ids: llmProfileIds,
      active_llm_profile_id: activeLLMProfileId ?? null,
    }),
  deleteTask: (id: string, options: DeleteTaskOptions) =>
    del<DeleteTaskResult>(`/tasks/${id}`, options),
  controlTask: (id: string, action: "pause" | "resume") =>
    post<{ id: string; paused: boolean; queued: boolean; status: string }>(
      `/tasks/${id}/control`,
      { action },
    ),
  controlTasksBatch: (taskIds: string[], action: "pause" | "resume") =>
    post<{ items: BatchControlItem[] }>("/tasks/control/batch", {
      task_ids: taskIds,
      action,
    }),
  emergencyStopCampaign: () =>
    post<{ items: BatchControlItem[] }>("/system/campaign/emergency-stop", {
      confirmed: true,
    }),
  taskArchives: (input?: {
    page?: number;
    size?: number;
    q?: string;
    state?: string;
  }) => {
    const query = new URLSearchParams();
    query.set("page", String(input?.page ?? 1));
    query.set("size", String(input?.size ?? 20));
    if (input?.q) query.set("q", input.q);
    if (input?.state) query.set("state", input.state);
    return get<TaskArchivePage>(`/task-archives?${query.toString()}`).then(
      (response) => ({
        ...response,
        items: arr(response.items),
      }),
    );
  },
  taskArchive: (id: number) => get<TaskArchive>(`/task-archives/${id}`),
  archiveTask: (id: string) => post<TaskArchive>(`/tasks/${id}/archive`),
  archiveTasks: (taskIds: string[]) =>
    post<{ items: ArchiveBatchItem[] }>("/tasks/archive/batch", {
      task_ids: taskIds,
    }),
  restoreTaskArchive: (id: number) =>
    post<TaskArchive>(`/task-archives/${id}/restore`),
  restoreTaskArchives: (archiveIds: number[]) =>
    post<{ items: ArchiveBatchItem[] }>("/task-archives/restore/batch", {
      archive_ids: archiveIds,
    }),
  deleteTaskArchive: (id: number) => del<TaskArchive>(`/task-archives/${id}`),
  deleteTaskArchives: (archiveIds: number[]) =>
    post<{ items: ArchiveBatchItem[] }>("/task-archives/delete/batch", {
      archive_ids: archiveIds,
    }),
  controlIntent: (
    taskId: string,
    intentId: string,
    action: "pause" | "resume" | "cancel",
    reason?: string,

    mode?: "soft" | "hard",
  ) =>
    post<{
      id: number;
      state: "paused" | "open" | "deleted" | "";
      deleted?: {
        intents: number;
        facts: number;
        findings: number;
        activities: number;
      };
    }>(`/tasks/${taskId}/intents/${intentId}/control`, {
      action,
      reason: reason ?? "",
      mode: mode ?? "soft",
    }),
  sendWorkerMessage: (
    taskId: string,
    intentId: string,
    message: string,
    requestId: string,
  ) =>
    post<{
      id: number;
      state: "running";
      accepted: true;
      request_id: string;
    }>(`/tasks/${taskId}/intents/${intentId}/messages`, {
      message,
      request_id: requestId,
    }),
  taskLLMResolution: (id: string) =>
    get<TaskLLMResolutions>(`/tasks/${id}/llm/resolution`),

  rerunIntent: (taskId: string, intentId: string) =>
    post<{ id: string; reopened: number }>(
      `/tasks/${taskId}/intents/${intentId}/rerun`,
    ),

  rerunBlocked: (taskId: string) =>
    post<{ id: string; reopened: number }>(
      `/tasks/${taskId}/intents/rerun-blocked`,
    ),
  setActive: (id: string) => post<{ active: string }>("/active", { id }),
  // ---- stats ----
  stats: (task?: string) => get<Stats>(`/stats${tq(task)}`),

  taskCoverage: (id: string) =>
    get<{
      enabled: boolean;
      scope_rows: number;
      denominator: number;
      tested: number;
      pct: number | null;
      by_type: { type: string; total: number; tested: number }[];
    }>(`/tasks/${id}/coverage`),

  taskCoverageGraph: (id: string) =>
    get<CoverageGraphData>(`/tasks/${id}/coverage-graph`),
  taskIOCGraph: (id: string, seed = "", hops = 3) => {
    const q = new URLSearchParams();
    if (seed) q.set("seed", seed);
    q.set("hops", String(hops));
    return get<IOCGraph>(`/tasks/${id}/ioc-graph?${q.toString()}`);
  },

  usageStats: (days = 365) => get<UsageStats>(`/tokens/usage?days=${days}`),

  taskGoals: (id: string) =>
    get<{ goals: TaskGoal[] | null }>(`/tasks/${id}/goals`).then(
      (response) => ({ goals: arr(response.goals) }),
    ),

  addGoal: (id: string, text: string, vulnclass?: string) =>
    post<TaskGoal>(`/tasks/${id}/goals`, { text, vulnclass: vulnclass ?? "" }),

  updateGoal: (id: string, goalId: string, text: string, vulnclass?: string) =>
    patch<TaskGoal>(`/tasks/${id}/goals/${goalId}`, {
      text,
      vulnclass: vulnclass ?? "",
    }),

  deleteGoal: (id: string, goalId: string) =>
    del<{ ok: boolean }>(`/tasks/${id}/goals/${goalId}`),

  taskConstraints: (id: string) =>
    get<{ constraints: TaskConstraint[] | null }>(
      `/tasks/${id}/constraints`,
    ).then((response) => ({
      constraints: arr(response.constraints),
    })),

  addConstraint: (id: string, text: string, kind: TaskConstraint["kind"]) =>
    post<TaskConstraint>(`/tasks/${id}/constraints`, { text, kind }),

  updateConstraint: (
    id: string,
    constraintId: string,
    text: string,
    kind: TaskConstraint["kind"],
  ) =>
    patch<TaskConstraint>(`/tasks/${id}/constraints/${constraintId}`, {
      text,
      kind,
    }),

  deleteConstraint: (id: string, constraintId: string) =>
    del<{ ok: boolean }>(`/tasks/${id}/constraints/${constraintId}`),

  taskInterceptRules: (id: string) =>
    get<{ rules: AssetInterceptRule[] | null }>(
      `/tasks/${id}/intercept-rules`,
    ).then((r) => arr(r.rules)),
  createTaskInterceptRule: (id: string, rule: AssetInterceptRuleInput) =>
    post<AssetInterceptRule>(`/tasks/${id}/intercept-rules`, rule),
  updateTaskInterceptRule: (
    id: string,
    ruleId: number,
    rule: AssetInterceptRuleInput,
  ) => put<AssetInterceptRule>(`/tasks/${id}/intercept-rules/${ruleId}`, rule),
  deleteTaskInterceptRule: (id: string, ruleId: number) =>
    del<{ deleted: boolean }>(`/tasks/${id}/intercept-rules/${ruleId}`),
  toggleTaskInterceptRule: (id: string, ruleId: number, enabled: boolean) =>
    post<{ ok: boolean; enabled: boolean }>(
      `/tasks/${id}/intercept-rules/${ruleId}/toggle`,
      { enabled },
    ),

  taskScope: (id: string) =>
    get<{ scope: TaskScopeRow[] }>(`/tasks/${id}/scope`),

  addTaskScope: (id: string, kind: string, value: string, reason?: string) =>
    post<TaskScopeRow>(`/tasks/${id}/scope`, { kind, value, reason }),

  deleteTaskScope: (id: string, scopeId: number) =>
    del<{ ok: boolean }>(`/tasks/${id}/scope/${scopeId}`),

  taskAssetRefs: (id: string, assetId: number) =>
    get<CoverageAssetRefs>(`/tasks/${id}/asset-refs?asset_id=${assetId}`),

  // ---- assets ----
  // Server-side paginated: pass limit/offset, get back the page + full match total.
  assets: (type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?type=${type}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({
      assets: r?.assets ?? [],
      total: r?.total ?? r?.count ?? 0,
    })),
  searchAssets: (dsl: string, type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?dsl=${encodeURIComponent(dsl)}${type ? `&type=${encodeURIComponent(type)}` : ""}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({
      assets: r?.assets ?? [],
      total: r?.total ?? r?.count ?? 0,
    })),
  assetCounts: (taskId = "") =>
    get<Record<string, number>>(
      `/assets/counts${taskId ? `?task_id=${encodeURIComponent(taskId)}` : ""}`,
    ),
  deleteAssets: (ids: number[]) =>
    http<{ deleted: number }>("/assets", {
      method: "DELETE",
      body: JSON.stringify({ ids }),
    }),
  // task-scoped view of the same endpoint -- server-side paginated like `assets`
  taskAssets: (taskId: string, type = "", limit = 50, offset = 0) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?task_id=${encodeURIComponent(taskId)}&type=${encodeURIComponent(type)}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({
      assets: r?.assets ?? [],
      total: r?.total ?? r?.count ?? 0,
    })),
  // DSL search scoped to a task -- the backend forces the task_id filter, so it
  // always stays within that task's assets (same DSL grammar as `searchAssets`).
  searchTaskAssets: (
    taskId: string,
    dsl: string,
    type = "",
    limit = 50,
    offset = 0,
  ) =>
    get<{ count: number; total: number; assets: Asset[] }>(
      `/assets?task_id=${encodeURIComponent(taskId)}&dsl=${encodeURIComponent(dsl)}&type=${encodeURIComponent(type)}&limit=${limit}&offset=${offset}`,
    ).then((r) => ({
      assets: r?.assets ?? [],
      total: r?.total ?? r?.count ?? 0,
    })),
  attachTaskAssets: (
    taskId: string,
    assetIds: number[],
    sourceSummary: string,
  ) =>
    post<TaskAssetMutation>(`/tasks/${taskId}/assets`, {
      asset_ids: assetIds,
      source_summary: sourceSummary,
    }),
  registerTaskAssetScopes: (taskId: string, scope: CompanyScopeRule[]) =>
    post<TaskAssetScopeMutation>(`/tasks/${taskId}/assets`, { scope }),
  detachTaskAsset: (taskId: string, assetId: number) =>
    del<{ detached: number }>(`/tasks/${taskId}/assets/${assetId}`),
  taskIntentAssets: (taskId: string) =>
    get<{ assets: IntentAsset[] }>(`/tasks/${taskId}/intent-assets`).then((r) =>
      arr(r.assets),
    ),

  companies: () => get<Company[]>("/companies").then(arr),
  createCompany: (name: string, scope: CompanyScopeRule[]) =>
    post<{
      id: number;
      created: boolean;
      scope_added?: number;
      scope_invalid?: number;
      scope_errors?: string[];
    }>("/companies", {
      name,
      scope,
    }),
  addCompanyScope: (id: number, scope: CompanyScopeRule[], reason = "") =>
    post<CompanyScopeMutation>(`/companies/${id}/scope`, {
      scope,
      reason,
    }),
  updateCompanyScope: (id: number, scope: CompanyScopeRule[], reason = "") =>
    post<CompanyScopeMutation>(`/companies/${id}/scope`, {
      scope,
      reason,
      reset: true,
    }),
  deleteCompany: (id: number, deleteAssets = false) =>
    http<{ deleted: number; assets_deleted: number }>(`/companies/${id}`, {
      method: "DELETE",
      body: JSON.stringify({ delete_assets: deleteAssets }),
    }),

  // ---- exploration (per task) ----
  frontier: (task?: string) =>
    get<TaskNode[]>(`/exploration/frontier${tq(task)}`).then(arr),
  findings: (task?: string) =>
    get<Finding[]>(`/exploration/findings${tq(task)}`).then(arr),
  findingsPage: (q: FindingQuery) => {
    const p = findingFilterParams(q);
    p.set("page", String(q.page));
    p.set("limit", String(q.pageSize));
    return get<FindingsPage>(`/exploration/findings?${p.toString()}`);
  },
  findingGroups: (q: FindingQuery) => {
    const p = findingFilterParams(q);
    p.set("page", String(q.page));
    p.set("limit", String(q.pageSize));
    return get<FindingGroupsPage>(
      `/exploration/findings/groups?${p.toString()}`,
    );
  },

  findingAssetTree: (q: Omit<FindingQuery, "page" | "pageSize">) =>
    get<FindingAssetTree>(
      `/exploration/findings/asset-tree?${findingFilterParams(q).toString()}`,
    ),
  findingStats: () => get<FindingStats>("/exploration/findings/stats"),

  exportFindings: async (opts: {
    format: "md-single" | "md-zip" | "csv" | "json";
    scope: "filtered" | "all" | "selected";
    filters?: Omit<FindingQuery, "page" | "pageSize">;
    ids?: string[];
  }) => {
    const p = new URLSearchParams({ format: opts.format, scope: opts.scope });
    if (opts.scope === "selected") {
      p.set("ids", (opts.ids ?? []).join(","));
    } else if (opts.scope === "filtered" && opts.filters) {
      for (const [k, v] of findingFilterParams(opts.filters)) p.set(k, v);
    }
    const r = await fetch(`/api/exploration/findings/export?${p.toString()}`);
    if (!r.ok) throw new Error(`export: ${r.status}`);
    const blob = await r.blob();

    const disp = r.headers.get("Content-Disposition") ?? "";
    const m = disp.match(/filename="?([^"]+)"?/);
    const filename = m?.[1] ?? `findings-export`;
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  },
  getFinding: (id: string, contextTaskId?: string) =>
    get<Finding>(
      `/exploration/findings/${id}${contextTaskId ? `?context_task=${encodeURIComponent(contextTaskId)}` : ""}`,
    ),
  findingTraffic: (id: string, contextTask?: string) =>
    get<FindingTraffic>(
      `/exploration/findings/${id}/traffic${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  bindFindingTraffic: (
    id: string,
    traffic_refs: TrafficEvidenceRef[],
    contextTask?: string,
  ) =>
    post<FindingTraffic>(
      `/exploration/findings/${id}/traffic${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { traffic_refs },
    ),
  editFindingTraffic: (
    id: string,
    bindingId: string,
    version: number,
    fields: { role: TrafficEvidenceRole; note: string },
    contextTask?: string,
  ) =>
    patch<FindingTraffic>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { version, ...fields },
    ),
  removeFindingTraffic: (
    id: string,
    bindingId: string,
    version: number,
    contextTask?: string,
  ) =>
    del<FindingTraffic>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { version },
    ),
  orderFindingTraffic: (
    id: string,
    binding_ids: string[],
    version: number,
    contextTask?: string,
  ) =>
    http<FindingTraffic>(
      `/exploration/findings/${id}/traffic/order${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
      { method: "PUT", body: JSON.stringify({ binding_ids, version }) },
    ),
  findingTrafficDetail: (id: string, bindingId: string, contextTask?: string) =>
    get<FindingTrafficDetail>(
      `/exploration/findings/${id}/traffic/${bindingId}${contextTask ? `?context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  findingTrafficBody: (
    id: string,
    bindingId: string,
    side: "request" | "response",
    offset: number,
    contextTask?: string,
  ) =>
    get<EvidenceBodyPreview>(
      `/exploration/findings/${id}/traffic/${bindingId}/body?side=${side}&offset=${offset}${contextTask ? `&context_task=${encodeURIComponent(contextTask)}` : ""}`,
    ),
  downloadFindingTrafficBody: async (
    id: string,
    bindingId: string,
    side: "request" | "response",
    contextTask?: string,
  ) => {
    const response = await fetch(
      `/api/exploration/findings/${id}/traffic/${bindingId}/body?side=${side}&download=1${contextTask ? `&context_task=${encodeURIComponent(contextTask)}` : ""}`,
    );
    if (!response.ok) {
      const error = await response
        .json()
        .catch(() => ({ error: "Download failed" }));
      throw new Error(error.error ?? "Download failed");
    }
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `evidence-${bindingId}-${side}.bin`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },

  findingLineage: (id: string) =>
    get<{ nodes: TaskNode[]; edges: Edge[] }>(
      `/exploration/findings/${id}/lineage`,
    ),
  setFindingStatus: (id: string, status: FindingStatus) =>
    patch<Finding>(`/exploration/findings/${id}`, { status }),
  setFindingSeverity: (id: string, severity: Severity) =>
    patch<Finding>(`/exploration/findings/${id}`, { severity }),

  updateFinding: (
    id: string,
    fields: {
      name?: string;
      vulnclass?: string;
      severity?: Severity;
      status?: FindingStatus;
    },
  ) => patch<Finding>(`/exploration/findings/${id}`, fields),

  deleteFinding: (id: string) =>
    del<{ deleted: boolean; id: number }>(`/exploration/findings/${id}`),
  findingRetests: (id: string) =>
    get<{ retests: FindingRetest[] }>(
      `/exploration/findings/${encodeURIComponent(id)}/retests`,
    ).then((r) => arr(r.retests)),
  activeFindingRetests: () =>
    get<{ retests: ActiveFindingRetest[] }>(
      "/exploration/findings/retests/active",
    ).then((r) => arr(r.retests)),
  startFindingRetest: (id: string, notes: string) =>
    post<{ retest: FindingRetest; created: boolean }>(
      `/exploration/findings/${encodeURIComponent(id)}/retests`,
      {
        notes,
      },
    ),
  deepenFinding: (id: string, description: string) =>
    post<FindingDeepenResponse>(`/exploration/findings/${id}/deepen`, {
      description,
    }),
  intents: (task?: string) =>
    get<TaskNode[]>(`/exploration/intents${tq(task)}`).then(arr),
  tokenStats: (task?: string) =>
    get<{
      workers: TokenUsage[];
      sessions: SessionTokenUsage[];
      total: TokenTotal;
    }>(`/exploration/tokens${tq(task)}`).then((r) => ({
      workers: arr(r.workers),
      sessions: arr(r.sessions),
      total: r.total,
    })),
  tokenDaily: (days = 30) =>
    get<DailyTokenBucket[]>(`/tokens/daily?days=${days}`).then(arr),
  conversationTokens: () =>
    get<ConvTokenSummary[]>("/tokens/conversations")
      .then(arr)
      .catch(() => [] as ConvTokenSummary[]),
  explorationGraph: (task?: string) =>
    get<{ nodes: TaskNode[]; edges: Edge[] }>(`/exploration/graph${tq(task)}`),

  explorationNodes: (task: string, query: ExplorationNodeQuery = {}) => {
    const q = new URLSearchParams();
    if (task) q.set("task", task);
    q.set("page", String(query.page ?? 1));
    q.set("size", String(query.size ?? 20));
    if (query.kinds?.length) q.set("kind", query.kinds.join(","));
    if (query.states?.length) q.set("state", query.states.join(","));
    if (query.q?.trim()) q.set("q", query.q.trim());
    if (query.order === "asc") q.set("order", "asc");
    return get<ExplorationNodePage>(`/exploration/nodes?${q.toString()}`).then(
      (r) => ({
        items: arr(r.items),
        total: r.total ?? 0,
        page: r.page ?? 1,
        size: r.size ?? query.size ?? 20,
        edges: arr(r.edges),
        refs: r.refs ?? {},
        assets: r.assets ?? {},
      }),
    );
  },
  activity: (
    task?: string,
    opts?: { intent?: string; since?: number; limit?: number },
  ) => {
    const q = new URLSearchParams();
    if (task) q.set("task", task);
    if (opts?.intent) q.set("intent", opts.intent);
    if (opts?.since) q.set("since", String(opts.since));
    if (opts?.limit) q.set("limit", String(opts.limit));
    return get<{ items: Activity[]; cursor: number }>(
      `/exploration/activity?${q.toString()}`,
    ).then((r) => ({
      items: arr(r.items),
      cursor: r.cursor ?? 0,
    }));
  },
  activityDetail: (id: number, task?: string) =>
    get<{ detail: string }>(`/exploration/activity/${id}${tq(task)}`),
  // Reverse-paginated session history. session = "main" | "plan" | "intent:<id>".
  // before=0 -> latest page; before=<id> -> the older page ending before that id.
  // snapshotCursor is the TASK-level max id at query time -- open the task SSE at
  // since=snapshotCursor so history (id<=cursor) and the live tail (id>cursor) meet
  // gap-free. hasMore = still-older steps exist (drives scroll-up loading).
  activityHistory: (task: string, session: string, before = 0, limit = 200) => {
    const q = new URLSearchParams({ session, limit: String(limit) });
    if (task) q.set("task", task);
    if (before > 0) q.set("before", String(before));
    return get<{
      items: Activity[];
      snapshot_cursor: number;
      earliest_cursor: number;
      has_more: boolean;
    }>(`/exploration/activity/history?${q.toString()}`).then((r) => ({
      items: arr(r.items),
      snapshotCursor: r.snapshot_cursor ?? 0,
      earliestCursor: r.earliest_cursor ?? 0,
      hasMore: !!r.has_more,
    }));
  },
  // Paged worker (intent) session list -- reaches past the legacy fixed 300 cap.
  // before=0 -> newest page; before=<id> -> older page. has_more = older intents exist.
  intentsPage: (task: string, before = 0, limit = 300) => {
    const q = new URLSearchParams({ limit: String(limit) });
    if (task) q.set("task", task);
    q.set("before", String(before > 0 ? before : 0));
    q.set("page", "1"); // marker so the backend returns the paged {items,has_more} shape
    return get<{ items: TaskNode[]; has_more: boolean }>(
      `/exploration/intents?${q.toString()}`,
    ).then((r) => ({
      items: arr(r.items),
      hasMore: !!r.has_more,
    }));
  },

  // Main-agent conversation segments of a task. Each segment is a resettable session
  // (clean transcript/context) over the same task; `current` is the writable one.
  mainSessions: (task: string) =>
    get<{ sessions: { seq: number; created_at: string }[]; current: number }>(
      `/exploration/main-sessions${tq(task)}`,
    ).then((r) => ({ sessions: arr(r.sessions), current: r.current ?? 0 })),
  // Start a fresh main-agent session segment (does not touch the task's graph/assets/goal).
  newMainSession: (task: string) =>
    post<{ seq: number; created_at: string; current: number }>(
      `/exploration/main-session/new${tq(task)}`,
    ),

  // ---- traffic / audit / report / chat ----
  audit: (task?: string) => get<Audit>(`/audit${tq(task)}`),
  traffic: (
    page = 0,
    size = 100,
    host = "",
    method = "",
    q = "",
    opts: {
      body?: string;
      path?: string;
      status?: string;
      respMin?: string;
      respMax?: string;
      sort?: string;
      order?: string;
    } = {},
  ) =>
    get<TrafficResp>(
      `/traffic?page=${page}&size=${size}` +
        (host ? `&host=${encodeURIComponent(host)}` : "") +
        (method && method !== "all"
          ? `&method=${encodeURIComponent(method)}`
          : "") +
        (q ? `&q=${encodeURIComponent(q)}` : "") +
        (opts.body ? `&body=${encodeURIComponent(opts.body)}` : "") +
        (opts.path ? `&path=${encodeURIComponent(opts.path)}` : "") +
        (opts.status && opts.status !== "all"
          ? `&status=${encodeURIComponent(opts.status)}`
          : "") +
        (opts.respMin ? `&resp_min=${encodeURIComponent(opts.respMin)}` : "") +
        (opts.respMax ? `&resp_max=${encodeURIComponent(opts.respMax)}` : "") +
        (opts.sort ? `&sort=${encodeURIComponent(opts.sort)}` : "") +
        (opts.order ? `&order=${encodeURIComponent(opts.order)}` : ""),
    ),
  trafficExchange: (id: string) =>
    get<TrafficDetail>(`/traffic/exchange?id=${encodeURIComponent(id)}`),
  trafficHosts: () => get<{ hosts: TrafficHost[] }>(`/traffic/hosts`),
  trafficDeleteHost: (host: string) =>
    del<{ deleted: number }>(`/traffic?host=${encodeURIComponent(host)}`),
  trafficDeleteHosts: (hosts: string[]) =>
    del<{ deleted: number }>(`/traffic/hosts`, { hosts }),
  // Purges every exchange and compacts the index; `reclaimed` is the bytes of
  // index handed back to the filesystem. Evidence bound to findings is kept.
  trafficDeleteAll: () =>
    del<{ deleted: number; reclaimed: number }>(`/traffic/all`),

  // ---- app settings (runtime toggles) ----
  settings: () => get<Settings>(`/settings`),
  setSettings: (patch: Partial<Settings>) => put<Settings>(`/settings`, patch),
  // Run a real "test" search with the given (or saved) config to verify it works.
  testWebSearch: (patch: {
    web_search_backend?: string;
    web_search_proxy?: string;
    brave_search_api_key?: string;
    tavily_search_api_key?: string;
  }) =>
    post<{ ok: boolean; error?: string; count?: number; backend?: string }>(
      `/settings/web-search/test`,
      patch,
    ),

  notifyMeta: () => get<NotificationMeta>(`/notify/meta`),
  notifyChannels: () =>
    get<{ channels: NotificationChannel[] }>(`/notify/channels`).then((r) =>
      arr(r.channels),
    ),
  notifyCreateChannel: (payload: {
    name: string;
    kind: string;
    enabled?: boolean;
    mode?: string;
    config: Record<string, unknown>;
    filter?: NotificationFilter;
    rate_per_min?: number;
  }) => post<{ id: number }>(`/notify/channels`, payload),

  notifyUpdateChannel: (
    id: number,
    payload: {
      name?: string;
      kind?: string;
      enabled?: boolean;
      mode?: string;
      config?: Record<string, unknown>;
      filter?: NotificationFilter;
      rate_per_min?: number;
    },
  ) => patch<{ id: number }>(`/notify/channels/${id}`, payload),
  notifyDeleteChannel: (id: number) =>
    del<{ ok: boolean }>(`/notify/channels/${id}`),

  notifyTestChannel: (id: number) =>
    post<{ ok: boolean; latency_ms: number }>(`/notify/channels/${id}/test`),
  notifyDeliveries: (
    q: {
      channelId?: number;
      state?: string;
      page?: number;
      pageSize?: number;
    } = {},
  ) => {
    const p = new URLSearchParams();
    if (q.channelId) p.set("channel_id", String(q.channelId));
    if (q.state) p.set("state", q.state);
    p.set("page", String(q.page ?? 1));
    p.set("page_size", String(q.pageSize ?? 50));
    return get<{
      deliveries: NotificationDelivery[];
      total: number;
      page: number;
      page_size: number;
    }>(`/notify/deliveries?${p.toString()}`).then((r) => ({
      ...r,
      deliveries: arr(r.deliveries),
    }));
  },
  notifyRetryDelivery: (id: number) =>
    post<{ ok: boolean }>(`/notify/deliveries/${id}/retry`),
  report: async (task?: string, format: "markdown" | "html" = "markdown") => {
    if (MOCK) return mockReport(task);
    const formatQuery =
      format === "html" ? `${task ? "&" : "?"}format=html` : "";
    const r = await fetch(`/api/report${tq(task)}${formatQuery}`);
    if (!r.ok) throw new Error(`report: ${r.status}`);
    return r.text();
  },
  chatMentions: (
    kind: string,
    query: string,
    signal?: AbortSignal,
    cursor = "",
  ) =>
    http<{ items: ChatMention[]; next_cursor?: string }>(
      `/chat/mentions?${new URLSearchParams({ kind, q: query, cursor })}`,
      { signal },
    ),
  chat: (
    message: string,
    task?: string,
    attachments?: ChatAttachment[],
    seg?: number,
  ) =>
    post<{ reply: string; mode: string }>(`/chat${tq(task)}`, {
      message,
      attachments,
      seg,
    }),
  chatStatus: (taskId: string) =>
    get<{ running: boolean }>(`/tasks/${taskId}/chat/status`),

  chatUpload: async (
    scope: "task" | "session" | "staging",
    id: string,
    files: File[],
  ) => {
    if (MOCK)
      return {
        attachments: files.map((f) => ({
          name: f.name,
          path: `uploads/${f.name}`,
          size: f.size,
          abs: `/mock/${f.name}`,
        })),
      };
    const fd = new FormData();
    for (const f of files) fd.append("file", f);
    const r = await fetch(
      `/api/chat/upload?scope=${scope}&id=${encodeURIComponent(id)}`,
      {
        method: "POST",
        body: fd,
      },
    );
    if (!r.ok) throw new Error(`Upload failed: ${r.status} ${await r.text()}`);
    return r.json() as Promise<{ attachments: ChatAttachment[] }>;
  },
  stopChat: (taskId: string) =>
    post<{ status: string }>(`/tasks/${taskId}/chat/stop`, {}),
  gc: (ttl = 86400) => post<{ removed: number }>(`/gc?ttl=${ttl}`, {}),

  // ---- LLM ----
  getLLM: () =>
    get<{
      configured: boolean;
      provider: string;
      model: string;
      base_url: string;
      proxy?: string;
      key_set: boolean;
      rate_per_second?: number;
      rate_per_minute?: number;
      context_window_k?: number;
      thinking_type?: string;
      reasoning_effort?: string;
    }>("/llm"),
  setLLM: (
    provider: string,
    model: string,
    base_url: string,
    api_key: string,
    rate_per_second = 0,
    rate_per_minute = 0,
    proxy = "",
    context_window_k = 0,
  ) =>
    post("/llm", {
      provider,
      model,
      base_url,
      proxy,
      api_key,
      rate_per_second,
      rate_per_minute,
      context_window_k,
    }),
  testLLM: (
    provider: string,
    model: string,
    base_url: string,
    api_key: string,
    proxy = "",
    thinking_type = "",
    reasoning_effort = "",
    profile_id?: number,
    streaming = true,
    session_header_key = "",
  ) =>
    post<{
      ok: boolean;
      error?: string;
      latency_ms?: number;
      model?: string;
      reply?: string;
    }>("/llm/test", {
      provider,
      model,
      base_url,
      proxy,
      api_key,
      thinking_type,
      reasoning_effort,
      profile_id,
      streaming,
      session_header_key,
    }),

  llmCliProbe: (adapter = "codex") =>
    post<{
      present: boolean;
      supported: boolean;
      ready: boolean;
      version: string;
      adapter: string;
      hint: string;
    }>("/llm/cli-probe", { cli_adapter: adapter }),
  cliDiscover: () => get<CLIDiscoverResult>("/system/cli/discover?deep=1"),
  campaignTelemetry: () => get<CampaignTelemetry>("/system/campaign/telemetry"),
  llmProfiles: () =>
    get<{ profiles: LLMProfile[] }>("/llm/profiles").then((r) =>
      arr(r.profiles),
    ),
  saveLLMProfile: (p: {
    id?: number; // omit/0 = create; set = update that profile
    name: string;
    format: string;
    kind?: string;
    cli_adapter?: string;
    cli_exe_path?: string;
    model: string;
    base_url?: string;
    proxy?: string;
    api_key?: string; // blank on update keeps the existing key
    rate_per_second?: number;
    rate_per_minute?: number;
    context_window_k?: number;
    thinking_type?: string;
    reasoning_effort?: string;
    priority?: number;
    pool_exclude?: boolean;
    streaming?: boolean;
    max_tokens?: number;
    max_tokens_field?: string;
    session_header_key?: string;
    retry?: LLMRetryOverride;
  }) => post<{ id: number }>("/llm/profiles", p),
  deleteLLMProfile: (id: string) =>
    del<{ deleted: number }>(`/llm/profiles/${id}`),
  activateLLMProfile: (id: string) =>
    post<{ ok: boolean }>("/llm/profiles/active", { id: Number(id) }),

  llmPool: () => get<LLMPoolStatus>("/llm/pool"),

  resetLLMPool: (id?: string) =>
    post<LLMPoolStatus>("/llm/pool/reset", { id: id ? Number(id) : 0 }),

  unsuppressCLIAdapter: (adapter: string) =>
    post<LLMPoolStatus>("/llm/cli-fallback/unsuppress", { adapter }),

  llmRetryPolicy: () => get<LLMRetryPolicy>("/llm/retry-policy"),
  saveLLMRetryPolicy: (p: LLMRetryPolicy) =>
    post<LLMRetryPolicy>("/llm/retry-policy", p),
  fetchLLMModels: (
    provider: string,
    base_url: string,
    api_key: string,
    proxy = "",
    profile_id?: number,
  ) =>
    post<{ ok: boolean; error?: string; models?: string[] }>("/llm/models", {
      provider,
      base_url,
      api_key,
      proxy,
      profile_id,
    }),

  // ---- agents ----
  agents: () => get<{ agents: Agent[] }>("/agents").then((r) => arr(r.agents)),
  getAgent: (key: string) => get<AgentDetail>(`/agents/${key}`),
  createAgent: (key: string, name: string, description = "") =>
    post<Agent>("/agents", { key, name, description }),
  updateAgent: (key: string, name: string, description = "") =>
    patch<{ ok: boolean }>(`/agents/${key}`, { name, description }),
  deleteAgent: (key: string) => del<{ deleted: string }>(`/agents/${key}`),

  saveAgentPrompt: (key: string, template: string, note = "") =>
    put<{ version: number }>(`/agents/${key}/prompt`, { template, note }),
  resetAgentPrompt: (key: string) =>
    post<{ version: number }>(`/agents/${key}/prompt/reset`, {}),

  saveAgentWrapup: (key: string, prompt: string, maxTurns?: number) =>
    put<{ ok: boolean }>(`/agents/${key}/wrapup`, {
      prompt,
      max_turns: maxTurns,
    }),
  resetAgentWrapup: (key: string) =>
    post<{
      ok: boolean;
      wrapup_default: string;
      wrapup_max_turns_default: number;
    }>(`/agents/${key}/wrapup/reset`, {}),

  saveAgentTaskTimeoutWrapup: (
    key: string,
    prompt: string,
    maxTurns?: number,
  ) =>
    put<{ ok: boolean }>(`/agents/${key}/wrapup/task-timeout`, {
      prompt,
      max_turns: maxTurns,
    }),
  resetAgentTaskTimeoutWrapup: (key: string) =>
    post<{
      ok: boolean;
      task_timeout_wrapup_default: string;
      task_timeout_wrapup_max_turns_default: number;
    }>(`/agents/${key}/wrapup/task-timeout/reset`, {}),

  agentTriggers: (key: string) =>
    get<{ triggers: AgentTrigger[] }>(`/agents/${key}/triggers`).then((r) =>
      arr(r.triggers),
    ),
  createTrigger: (
    key: string,
    t: Omit<AgentTrigger, "id" | "agent_key" | "last_fire">,
  ) => post<AgentTrigger>(`/agents/${key}/triggers`, t),
  updateTrigger: (
    id: number,
    t: Omit<AgentTrigger, "id" | "agent_key" | "last_fire">,
  ) => patch<{ ok: boolean }>(`/triggers/${id}`, t),
  deleteTrigger: (id: number) => del<{ deleted: number }>(`/triggers/${id}`),
  saveAgentConfig: (
    key: string,
    patch: {
      llm_profile_id?: number | null;
      max_turns?: number;
      run_seconds?: number;
      web_search?: boolean;
      interactive_shell?: boolean;
      trigger_run_mode?: "serial" | "parallel";
      trigger_merge_mode?: "by_task" | "all" | "none";
      trigger_max_parallel?: number;
    },
  ) => put<{ ok: boolean }>(`/agents/${key}/config`, patch),
  agentPromptVersions: (key: string) =>
    get<{ versions: PromptVersion[] }>(`/agents/${key}/prompts`).then((r) =>
      arr(r.versions),
    ),
  agentVariables: (key: string) =>
    get<{ variables: PromptVar[] }>(`/agents/${key}/variables`).then((r) =>
      arr(r.variables),
    ),
  previewAgentPrompt: (
    key: string,
    template: string,
    sample?: Record<string, string>,
  ) =>
    post<{ rendered: string; error?: string }>(
      `/agents/${key}/prompt/preview`,
      { template, sample },
    ),
  getAgentVisibility: (key: string) =>
    get<{ mcp: number[]; skill: string[] }>(`/agents/${key}/visibility`),
  setAgentVisibility: (key: string, mcp: number[], skill: string[]) =>
    put<{ ok: boolean }>(`/agents/${key}/visibility`, { mcp, skill }),

  tools: () => get<{ tools: Tool[] }>("/tools").then((r) => arr(r.tools)),
  saveTool: (
    key: string,
    patch: Pick<Tool, "description" | "schema" | "agents" | "enabled">,
  ) => put<{ ok: boolean }>(`/tools/${key}`, patch),
  resetTool: (key: string) => post<{ ok: boolean }>(`/tools/${key}/reset`, {}),

  createCustomTool: (
    t: Pick<
      Tool,
      | "key"
      | "description"
      | "schema"
      | "agents"
      | "enabled"
      | "kind"
      | "exec"
      | "deferred"
    >,
  ) => post<{ key: string }>("/tools/custom", t),
  updateCustomTool: (
    key: string,
    t: Pick<
      Tool,
      | "description"
      | "schema"
      | "agents"
      | "enabled"
      | "kind"
      | "exec"
      | "deferred"
    >,
  ) => put<{ ok: boolean }>(`/tools/custom/${key}`, t),
  deleteCustomTool: (key: string) =>
    del<{ deleted: string }>(`/tools/custom/${key}`),
  testCustomTool: (body: {
    kind: string;
    exec: Record<string, unknown>;
    params: Record<string, unknown>;
  }) => post<{ output: string; is_error: boolean }>("/tools/custom/test", body),
  detectPython: () =>
    post<{ python_interpreter: string }>("/settings/python/detect", {}),

  // ---- mcp ----
  mcpServers: () =>
    get<{ servers: MCPServer[] }>("/mcp").then((r) => arr(r.servers)),
  saveMcpServer: (m: Partial<MCPServer>) => post<{ id: number }>("/mcp", m),
  deleteMcpServer: (id: number) => del<{ deleted: number }>(`/mcp/${id}`),
  mcpTools: (id: number) =>
    get<{ tools: MCPTool[] }>(`/mcp/${id}/tools`).then((r) => arr(r.tools)),
  refreshMcpServer: (id: number) =>
    post<{ tools: MCPTool[] }>(`/mcp/${id}/refresh`, {}).then((r) =>
      arr(r.tools),
    ),

  skills: () =>
    get<{ skills: SkillItem[] }>("/skills").then((r) => arr(r.skills)),
  createSkill: (s: {
    name: string;
    description: string;
    compatibility?: string;
    mcps?: string[];
    instructions?: string;
  }) => post<{ name: string }>("/skills", s),
  // uploadSkill installs a skill from a .zip (multipart). Surfaces the backend

  uploadSkill: async (
    file: File,
    overwrite = false,
  ): Promise<{ name: string; files: number }> => {
    if (MOCK) return { name: file.name.replace(/\.zip$/i, ""), files: 1 };
    const fd = new FormData();
    fd.append("file", file);
    const r = await fetch(
      `/api/skills/upload${overwrite ? "?overwrite=true" : ""}`,
      {
        method: "POST",
        body: fd,
      },
    );
    const body = await r.json().catch(() => ({}));
    if (!r.ok)
      throw new ApiError(
        body?.error || `Upload failed (${r.status})`,
        r.status,
      );
    return body;
  },
  deleteSkill: (name: string) => del<{ deleted: string }>(`/skills/${name}`),
  updateSkillMeta: (
    name: string,
    meta: { mcps?: string[]; description?: string; compatibility?: string },
  ) => put<{ ok: boolean }>(`/skills/${name}/meta`, meta),
  createSkillDir: (skill: string, path: string) =>
    post<{ dir: string }>(`/skills/${skill}/dirs`, { path }),
  skillFiles: (name: string) =>
    get<{ files: string[] }>(`/skills/${name}/files`).then((r) => r.files),
  readSkillFile: (name: string, file: string) =>
    get<{ content: string; file: string }>(
      `/skills/${name}/files/${file}`,
    ).then((r) => r.content),
  writeSkillFile: (name: string, file: string, content: string) =>
    put<{ ok: boolean }>(`/skills/${name}/files/${file}`, { content }),
  deleteSkillPath: (skill: string, path: string) =>
    del<{ deleted: string }>(`/skills/${skill}/files/${path}`),
  skillUsage: (name: string, limit = 50) =>
    get<{ calls: SkillCall[] }>(`/skills/${name}/usage?limit=${limit}`).then(
      (r) => arr(r.calls),
    ),
  missingSkills: (limit = 20) =>
    get<{ missing: MissingSkill[] }>(`/skills/missing?limit=${limit}`).then(
      (r) => arr(r.missing),
    ),

  // ---- visibility (MCP resource side) ---- (agent ids are strings per spec)
  resourceVisibility: (kind: string, id: number) =>
    get<{ agents: string[] }>(`/visibility/${kind}/${id}`).then((r) =>
      arr(r.agents),
    ),
  toggleVisibility: (
    agentId: string,
    kind: string,
    resourceId: number,
    visible: boolean,
  ) =>
    post<{ ok: boolean }>("/visibility/toggle", {
      agent_id: agentId,
      kind,
      resource_id: resourceId,
      visible,
    }),

  skillVisibility: (name: string) =>
    get<{ agents: string[] }>(`/visibility/skill/${name}`).then((r) =>
      arr(r.agents),
    ),
  toggleSkillVisibility: (
    agentId: string,
    skillName: string,
    visible: boolean,
  ) =>
    post<{ ok: boolean }>("/visibility/skill/toggle", {
      agent_id: agentId,
      skill_name: skillName,
      visible,
    }),

  // ---- intercept pending (ask) ----
  interceptPending: () =>
    get<{ pending: InterceptPending[] }>("/intercept/pending").then((r) =>
      arr(r.pending),
    ),
  interceptGetOne: (id: number) =>
    get<InterceptPending>(`/intercept/pending/${id}`),
  interceptDecide: (id: number, decision: "allowed" | "denied") =>
    post<{ ok: boolean }>(`/intercept/pending/${id}/decide`, { decision }),
  interceptExecution: (id: number, conversationId?: number) =>
    get<import("@/lib/types").InterceptExecution>(
      `/intercept/history/${id}/execution${conversationId ? `?conversation=${conversationId}` : ""}`,
    ),
  interceptDetail: (id: number) =>
    get<InterceptDetail>(`/intercept/history/${id}`),
  interceptTask: (taskId: string) =>
    get<{ items: InterceptApprovalRow[] }>(`/intercept/task/${taskId}`).then(
      (r) => arr(r.items),
    ),

  tokensByModel: (task: string) =>
    get<{ models: ModelTokenStat[] }>(
      `/llm/records/by-model?task=${encodeURIComponent(task)}`,
    ),
};
