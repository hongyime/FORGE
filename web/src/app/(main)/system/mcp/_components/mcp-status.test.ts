import { describe, expect, it } from "vitest";

import { mcpStatusView } from "./mcp-status";

describe("mcpStatusView", () => {
  it("shows the live tool count for an ok server", () => {
    expect(mcpStatusView({ status: "ok", status_message: "2 tool(s) discovered", tools: ["a", "b"] })).toEqual({
      status: "ok",
      tone: "success",
      toolCount: 2,
      errorMessage: "",
    });
  });

  it("keeps the real failure message for an error server", () => {
    expect(mcpStatusView({ status: "error", status_message: "dial tcp: connection refused", tools: [] })).toEqual({
      status: "error",
      tone: "danger",
      toolCount: 0,
      errorMessage: "dial tcp: connection refused",
    });
  });

  it("treats a missing or empty status as unknown, never ok", () => {
    for (const server of [{}, { status: "" }, { status: "weird" }, null, undefined]) {
      expect(mcpStatusView(server)).toMatchObject({ status: "unknown", tone: "muted" });
    }
  });

  it("does not crash on missing fields", () => {
    expect(mcpStatusView({ status: "ok" })).toMatchObject({ toolCount: 0 });
    expect(mcpStatusView({ status: "error" })).toMatchObject({ errorMessage: "" });
    expect(mcpStatusView({ status: "ok", tools: null })).toMatchObject({ toolCount: 0 });
  });
});
