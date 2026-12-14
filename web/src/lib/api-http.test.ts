import { afterEach, beforeEach, expect, test, vi } from "vitest";

import { ApiError, api, http, sseUrl } from "@/lib/api";
import { auth } from "@/lib/auth";

const jsonResponse = (body: unknown, init: ResponseInit = {}) =>
  new Response(JSON.stringify(body), {
    ...init,
    headers: { "Content-Type": "application/json", ...init.headers },
  });

let fetchMock: ReturnType<typeof vi.fn>;

beforeEach(() => {
  fetchMock = vi.fn();
  vi.stubGlobal("fetch", fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

const lastInit = () => fetchMock.mock.calls[0]?.[1] as RequestInit;

test("http parses JSON and prefixes /api", async () => {
  fetchMock.mockResolvedValue(jsonResponse({ ok: true }));
  const result = await http<{ ok: boolean }>("/health");
  expect(result).toEqual({ ok: true });
  expect(fetchMock.mock.calls[0]?.[0]).toBe("/api/health");
});

test("http sets JSON content type for string bodies but not FormData", async () => {
  fetchMock.mockResolvedValue(jsonResponse({}));
  await http("/tasks", { method: "POST", body: JSON.stringify({ a: 1 }) });
  expect((lastInit().headers as Record<string, string>)["Content-Type"]).toBe("application/json");

  fetchMock.mockClear();
  fetchMock.mockResolvedValue(jsonResponse({}));
  await http("/upload", { method: "POST", body: new FormData() });
  expect((lastInit().headers as Record<string, string>)["Content-Type"]).toBeUndefined();
});

test("http returns undefined for 204", async () => {
  fetchMock.mockResolvedValue(new Response(null, { status: 204 }));
  await expect(http("/tasks/1", { method: "DELETE" })).resolves.toBeUndefined();
});

test("http surfaces the server error message as ApiError with status", async () => {
  fetchMock.mockResolvedValue(jsonResponse({ error: "  bad input  " }, { status: 400 }));
  await expect(http("/tasks", { method: "POST", body: "{}" })).rejects.toMatchObject({
    name: "ApiError",
    message: "bad input",
    status: 400,
  });
  await expect(http("/tasks", { method: "POST", body: "{}" })).rejects.toBeInstanceOf(ApiError);
});

test("http falls back to METHOD path: status for non-JSON errors", async () => {
  fetchMock.mockResolvedValue(new Response("oops", { status: 500 }));
  await expect(http("/tasks", { method: "POST", body: "{}" })).rejects.toMatchObject({
    message: "POST /tasks: 500",
    status: 500,
  });
});

test("http 401 on a non-auth path logs out and rejects Not authenticated", async () => {
  fetchMock.mockResolvedValue(jsonResponse({}, { status: 401 }));
  await expect(http("/tasks")).rejects.toThrow("Not authenticated");
  expect(fetchMock.mock.calls[0]?.[0]).toBe("/api/tasks");
  expect(fetchMock.mock.calls[1]?.[0]).toBe("/api/auth/logout");
  expect(fetchMock).toHaveBeenCalledTimes(2);
});

test("http 401 on an auth path does not redirect or log out", async () => {
  fetchMock.mockResolvedValue(jsonResponse({ error: "bad credentials" }, { status: 401 }));
  await expect(
    http("/auth/login", { method: "POST", body: JSON.stringify({ username: "FORGE", password: "x" }) }),
  ).rejects.toMatchObject({ message: "bad credentials", status: 401 });
  expect(fetchMock).toHaveBeenCalledTimes(1);
});

test("sseUrl honors NEXT_PUBLIC_SSE_BASE", () => {
  vi.stubEnv("NEXT_PUBLIC_SSE_BASE", "");
  expect(sseUrl("/api/tasks/1/stream")).toBe("/api/tasks/1/stream");
  vi.stubEnv("NEXT_PUBLIC_SSE_BASE", "https://example.test");
  expect(sseUrl("/api/tasks/1/stream")).toBe("https://example.test/api/tasks/1/stream");
});

test("auth.clearToken posts logout same-origin with keepalive", async () => {
  fetchMock.mockResolvedValue(jsonResponse({}));
  await auth.clearToken();
  expect(fetchMock.mock.calls[0]?.[0]).toBe("/api/auth/logout");
  expect(lastInit()).toMatchObject({ method: "POST", credentials: "same-origin", keepalive: true });
});

test("api.createTask maps camelCase input to the snake_case payload", async () => {
  fetchMock.mockResolvedValue(jsonResponse({ id: "42" }));
  const task = await api.createTask({ description: "desc", goal: "goal" });
  expect(task.id).toBe("42");
  expect(fetchMock.mock.calls[0]?.[0]).toBe("/api/tasks");
  expect(lastInit().method).toBe("POST");
  expect(JSON.parse(String(lastInit().body))).toEqual({
    name: "",
    category_id: null,
    description: "desc",
    goal: "goal",
    llm_profile_ids: [],
    source_task_ids: [],
    company_ids: [],
    timeout_seconds: 0,
    seed_first_intent: false,
    plan_heartbeat_seconds: 0,
    coverage_enabled: true,
    intercept_rules: [],
  });
});
