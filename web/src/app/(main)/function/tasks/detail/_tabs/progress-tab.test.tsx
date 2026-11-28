import "@testing-library/jest-dom/vitest";
import { act, render, screen, waitFor } from "@testing-library/react";
import { NextIntlClientProvider } from "next-intl";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import messages from "@/../messages/en.json";
import { api } from "@/lib/api";
import type { Activity } from "@/lib/types";

import {
  LADDER_PHASES,
  ladderFromActivities,
  mergeActivities,
  ProgressTab,
  phaseStatus,
  progressConnection,
} from "./progress-tab";

vi.mock("@/lib/mock/enabled", () => ({ MOCK: false }));
vi.mock("@/lib/api", () => ({
  api: { activity: vi.fn() },
  sseUrl: (path: string) => path,
}));

function row(seq: number, kind: Activity["kind"], metadata: Activity["metadata"], summary = ""): Activity {
  return { seq, worker: "planner", ts: "2026-10-31T00:00:00Z", kind, summary, metadata };
}

class FakeEventSource {
  static instances: FakeEventSource[] = [];
  onopen: (() => void) | null = null;
  onerror: (() => void) | null = null;
  onmessage: ((event: { data: string }) => void) | null = null;
  closed = false;

  constructor(readonly url: string) {
    FakeEventSource.instances.push(this);
  }

  close() {
    this.closed = true;
  }
}

describe("ladderFromActivities", () => {
  it("keeps the typed ladder order and maps phase rows to status", () => {
    const phases = ladderFromActivities([
      row(1, "phase", { phase: "scope", status: "done", duration_ms: 1200, evidence_count: 3 }),
      row(2, "phase", { phase: "recon", status: "entered" }),
      row(3, "phase", { phase: "vuln", status: "failed" }),
    ]);

    expect(phases.map((phase) => phase.phase)).toEqual([...LADDER_PHASES]);
    expect(phases.map((phase) => phase.status)).toEqual([
      "done",
      "active",
      "pending",
      "failed",
      "pending",
      "pending",
      "pending",
    ]);
    expect(phases[0]).toMatchObject({ durationMS: 1200, evidenceCount: 3 });
  });

  it("groups step rows under their phase and reads tool, recipe, and status", () => {
    const phases = ladderFromActivities([
      row(1, "tool", { phase: "recon", status: "ok", tool: "nmap", recipe_id: "recon-tcp-scan" }),
      row(2, "tool", { phase: "recon", status: "started", tool: "dig" }),
      row(3, "tool", { phase: "scope", status: "skipped" }),
    ]);

    const recon = phases.find((phase) => phase.phase === "recon");
    expect(recon?.status).toBe("active");
    expect(recon?.steps).toEqual([
      { seq: 1, tool: "nmap", recipeID: "recon-tcp-scan", status: "ok", summary: "" },
      { seq: 2, tool: "dig", recipeID: "", status: "started", summary: "" },
    ]);
    expect(phases.find((phase) => phase.phase === "scope")?.status).toBe("done");
  });

  it("derives pending, active, done, and failed from step rows when no phase row exists", () => {
    expect(phaseStatus(undefined, [])).toBe("pending");
    expect(phaseStatus(undefined, [{ seq: 1, tool: "", recipeID: "", status: "started", summary: "" }])).toBe("active");
    expect(phaseStatus(undefined, [{ seq: 1, tool: "", recipeID: "", status: "ok", summary: "" }])).toBe("done");
    expect(phaseStatus(undefined, [{ seq: 1, tool: "", recipeID: "", status: "error", summary: "" }])).toBe("failed");
  });

  it("ignores non-ladder rows and unknown phases", () => {
    const phases = ladderFromActivities([
      row(1, "text", { phase: "recon" }),
      row(2, "tool", { phase: "not-a-phase" } as unknown as Activity["metadata"]),
      row(3, "tool", { status: "ok" }),
    ]);
    expect(phases.every((phase) => phase.status === "pending" && phase.steps.length === 0)).toBe(true);
  });
});

describe("progressConnection", () => {
  it("reports idle before the history load and error after a failed load", () => {
    expect(progressConnection(false, false, null)).toBe("idle");
    expect(progressConnection(false, false, "boom")).toBe("error");
  });

  it("reports live only while the stream is open", () => {
    expect(progressConnection(true, true, null)).toBe("live");
    expect(progressConnection(false, true, null)).toBe("reconnecting");
  });
});

describe("mergeActivities", () => {
  it("dedups by seq and lets the newer record win", () => {
    const merged = mergeActivities(
      [row(1, "tool", { phase: "recon", status: "started" }, "old")],
      [row(1, "tool", { phase: "recon", status: "ok" }, "new"), row(2, "phase", { phase: "recon", status: "done" })],
    );
    expect(merged.map((item) => item.seq)).toEqual([1, 2]);
    expect(merged[0].summary).toBe("new");
  });
});

describe("ProgressTab reconnect banner", () => {
  beforeEach(() => {
    FakeEventSource.instances = [];
    vi.stubGlobal("EventSource", FakeEventSource);
    vi.mocked(api.activity).mockResolvedValue({
      items: [
        row(1, "phase", { phase: "scope", status: "done" }),
        row(2, "tool", { phase: "recon", status: "started", tool: "nmap" }),
      ],
      cursor: 2,
    });
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.clearAllMocks();
  });

  it("pauses live updates on SSE error without dropping the last rows", async () => {
    render(
      <NextIntlClientProvider locale="en" messages={messages}>
        <ProgressTab taskId="t1" goal="example.com" />
      </NextIntlClientProvider>,
    );

    await waitFor(() => expect(FakeEventSource.instances).toHaveLength(1));
    const source = FakeEventSource.instances[0];

    await act(async () => {
      source.onopen?.();
    });
    expect(screen.queryByRole("status")).not.toBeInTheDocument();

    await act(async () => {
      source.onerror?.();
    });
    expect(screen.getByRole("status")).toHaveTextContent("Live updates paused -- reconnecting...");
    expect(screen.getByText("Scope")).toBeInTheDocument();
    expect(screen.getByText("nmap")).toBeInTheDocument();
    expect(screen.getByText("Recon")).toBeInTheDocument();
  });

  it("polls a later row after an SSE error", async () => {
    vi.mocked(api.activity)
      .mockResolvedValueOnce({
        items: [
          row(1, "phase", { phase: "scope", status: "done" }),
          row(2, "tool", { phase: "recon", status: "started", tool: "nmap" }),
        ],
        cursor: 2,
      })
      .mockResolvedValueOnce({
        items: [row(3, "tool", { phase: "recon", status: "ok", tool: "dig" })],
        cursor: 3,
      });
    render(
      <NextIntlClientProvider locale="en" messages={messages}>
        <ProgressTab taskId="t1" goal="example.com" />
      </NextIntlClientProvider>,
    );

    await waitFor(() => expect(FakeEventSource.instances).toHaveLength(1));
    await act(async () => {
      FakeEventSource.instances[0].onerror?.();
    });
    await waitFor(() => expect(screen.getByText("dig")).toBeInTheDocument(), { timeout: 3_000 });
  });

  it("polls a later row when EventSource is unavailable", async () => {
    vi.stubGlobal("EventSource", undefined);
    vi.mocked(api.activity)
      .mockResolvedValueOnce({
        items: [row(1, "phase", { phase: "scope", status: "done" })],
        cursor: 1,
      })
      .mockResolvedValueOnce({
        items: [row(2, "tool", { phase: "recon", status: "ok", tool: "dig" })],
        cursor: 2,
      });

    render(
      <NextIntlClientProvider locale="en" messages={messages}>
        <ProgressTab taskId="t1" goal="example.com" />
      </NextIntlClientProvider>,
    );

    await waitFor(() => expect(screen.getByText("dig")).toBeInTheDocument(), { timeout: 3_000 });
    expect(FakeEventSource.instances).toHaveLength(0);
  });
});
