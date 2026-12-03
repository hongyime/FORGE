import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { NextIntlClientProvider } from "next-intl";
import { afterEach, describe, expect, it } from "vitest";

import messages from "@/../messages/en.json";
import type { Stats } from "@/lib/types";

import { OutcomeStrip } from "./outcome-strip";

function renderStrip(stats: Stats | null) {
  return render(
    <NextIntlClientProvider locale="en" messages={messages} timeZone="UTC">
      <OutcomeStrip stats={stats} />
    </NextIntlClientProvider>,
  );
}

const baseStats: Stats = {
  assets: 0,
  engine_mode: "idle",
  llm_configured: false,
  roe_enabled: false,
  findings_confirmed: 0,
};

afterEach(() => cleanup());

describe("OutcomeStrip", () => {
  it("renders the outcome counters with English labels", () => {
    renderStrip({
      ...baseStats,
      tasks_by_status: { created: 1, running: 2, paused: 0, done: 4, failed: 1, timeout: 0 },
      terminal_success: 0.8,
      created_older_than_15m: 3,
      admission_source: { manual: 5, feed: 2, endpoint: 1 },
      verifier_state: { "": 6, "nuclei-match": 2, queued: 1 },
    });
    const strip = screen.getByTestId("outcome-strip");
    const text = strip.textContent ?? "";

    // Requirement 12.6: English labels.
    expect(text).toContain("Terminal success");
    expect(text).toContain("Created > 15m");
    expect(text).toContain("Tasks by status");
    expect(text).toContain("Admission source");
    expect(text).toContain("Verifier state");

    // Counts from the payload.
    expect(text).toContain("80%"); // terminal_success rounded
    expect(text).toContain("Done 4");
    expect(text).toContain("Manual 5");
    // Empty-string verifier state is labeled "blank"; decision_source absent.
    expect(text).toContain("blank 6");
    expect(text).toContain("nuclei-match 2");
    expect(text).not.toContain("decision");
  });

  it("renders zeros, not an error, for an empty database", () => {
    renderStrip({
      ...baseStats,
      tasks_by_status: { created: 0, running: 0, paused: 0, done: 0, failed: 0, timeout: 0 },
      terminal_success: 0,
      created_older_than_15m: 0,
      admission_source: { manual: 0, feed: 0, endpoint: 0 },
      verifier_state: { "": 0, "nuclei-match": 0, queued: 0 },
    });
    const text = screen.getByTestId("outcome-strip").textContent ?? "";
    expect(text).toContain("0%");
    expect(text).toContain("Done 0");
    expect(text).toContain("blank 0");
  });

  it("renders without crashing when outcome fields are missing (older payload)", () => {
    renderStrip(baseStats);
    expect(screen.getByTestId("outcome-strip")).toBeInTheDocument();
    const text = screen.getByTestId("outcome-strip").textContent ?? "";
    expect(text).toContain("Done 0");
  });
});
