import { beforeEach, expect, test, vi } from "vitest";

import { api } from "@/lib/api";

const jsonResponse = (body: unknown, init: ResponseInit = {}) =>
  new Response(JSON.stringify(body), {
    ...init,
    headers: { "Content-Type": "application/json", ...init.headers },
  });

beforeEach(() => {
  vi.stubGlobal("fetch", vi.fn());
  localStorage.removeItem("forge_token");
  vi.unstubAllGlobals();
});

test("initPassword sends only the password to /auth/init and omits setup_token", async () => {
  const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ token: "jwt" }));
  const originalFetch = globalThis.fetch;
  globalThis.fetch = fetchMock as unknown as typeof fetch;
  try {
    const result = await api.initPassword("long-enough password");

    expect(result.token).toBe("jwt");
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0]?.[0]).toBe("/api/auth/init");
    const init = fetchMock.mock.calls[0]?.[1] as RequestInit;
    expect(init.method).toBe("POST");
    const body = JSON.parse(String(init.body)) as Record<string, unknown>;
    expect(body).toEqual({ password: "long-enough password" });
    expect("setup_token" in body).toBe(false);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("authStatus reads initialization state from /auth/status", async () => {
  const fetchMock = vi
    .fn()
    .mockResolvedValue(jsonResponse({ initialized: false }));
  const originalFetch = globalThis.fetch;
  globalThis.fetch = fetchMock as unknown as typeof fetch;
  try {
    const status = await api.authStatus();

    expect(status.initialized).toBe(false);
    expect(fetchMock.mock.calls[0]?.[0]).toBe("/api/auth/status");
    expect(
      (fetchMock.mock.calls[0]?.[1] as RequestInit).method,
    ).toBeUndefined();
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("initPassword surfaces the server error message verbatim", async () => {
  const fetchMock = vi
    .fn()
    .mockResolvedValue(
      jsonResponse({ error: "password is too short" }, { status: 400 }),
    );
  const originalFetch = globalThis.fetch;
  globalThis.fetch = fetchMock as unknown as typeof fetch;
  try {
    await expect(api.initPassword("short")).rejects.toThrow(
      "password is too short",
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("login leaves the session token out of localStorage and request headers", async () => {
  const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ token: "jwt" }));
  const originalFetch = globalThis.fetch;
  globalThis.fetch = fetchMock as unknown as typeof fetch;
  try {
    await api.login("FORGE", "long-enough password");

    expect(localStorage.getItem("forge_token")).toBeNull();
    const init = fetchMock.mock.calls[0]?.[1] as RequestInit;
    expect(new Headers(init.headers).has("Authorization")).toBe(false);
  } finally {
    globalThis.fetch = originalFetch;
  }
});
