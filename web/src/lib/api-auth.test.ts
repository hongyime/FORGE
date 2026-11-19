import { beforeEach, expect, test, vi } from "vitest";

import { api } from "@/lib/api";

// /setup 이 토큰 없이 비밀번호만으로 초기화되는 계약(POST /api/auth/init)을 지키는지
// 클라이언트 측에서 재보증한다. Go 서버 쪽에는 setup_token_required 의 부재를 검사하는
// 테스트가 있고, 여기서는 요청 본문에 setup_token 이 남지 않았음을 검사한다.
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
  const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ initialized: false }));
  const originalFetch = globalThis.fetch;
  globalThis.fetch = fetchMock as unknown as typeof fetch;
  try {
    const status = await api.authStatus();

    expect(status.initialized).toBe(false);
    expect(fetchMock.mock.calls[0]?.[0]).toBe("/api/auth/status");
    expect((fetchMock.mock.calls[0]?.[1] as RequestInit).method).toBeUndefined();
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("initPassword surfaces the server error message verbatim", async () => {
  const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ error: "password is too short" }, { status: 400 }));
  const originalFetch = globalThis.fetch;
  globalThis.fetch = fetchMock as unknown as typeof fetch;
  try {
    await expect(api.initPassword("short")).rejects.toThrow("password is too short");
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
