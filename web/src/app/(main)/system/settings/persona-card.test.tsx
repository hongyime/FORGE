import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { NextIntlClientProvider } from "next-intl";
import { afterEach, describe, expect, it, vi } from "vitest";

import messages from "@/../messages/en.json";
import { api } from "@/lib/api";
import type { CurrentPersona } from "@/lib/types";

import SystemSettingsPage from "./page";

vi.mock("@/lib/api", () => ({
  api: {
    settings: vi.fn(),
    setSettings: vi.fn(),
    campaignTelemetry: vi.fn(),
    detectPython: vi.fn(),
    testWebSearch: vi.fn(),
  },
}));

vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));

const baseSettings = { traffic_capture: false };

function renderPage() {
  return render(
    <NextIntlClientProvider locale="en" messages={messages}>
      <SystemSettingsPage />
    </NextIntlClientProvider>,
  );
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("System settings persona/evasion card (UI-3)", () => {
  it("renders the active persona from campaign telemetry", async () => {
    const persona: CurrentPersona = {
      persona_index: 2,
      tls_target: "firefox",
      accept_language: "en-US,en;q=0.5",
      user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
      ua_fingerprint: "abc123def4567890",
      ja3: "",
      at: 1_700_000_000,
    };
    (api.settings as ReturnType<typeof vi.fn>).mockResolvedValue(baseSettings);
    (api.campaignTelemetry as ReturnType<typeof vi.fn>).mockResolvedValue({ current_persona: persona });

    renderPage();

    await waitFor(() => expect(screen.getByText(/2 \(firefox\)/)).toBeInTheDocument());
    expect(screen.getByText("en-US,en;q=0.5")).toBeInTheDocument();
    expect(screen.getByText(/Firefox\/133\.0/)).toBeInTheDocument();
    expect(screen.getByText("abc123def4567890")).toBeInTheDocument();
    // Empty JA3 shows the "pending" placeholder until TLS impersonation lands.
    expect(screen.getByText("pending")).toBeInTheDocument();
  });

  it("shows the empty state when no persona has been recorded", async () => {
    (api.settings as ReturnType<typeof vi.fn>).mockResolvedValue(baseSettings);
    (api.campaignTelemetry as ReturnType<typeof vi.fn>).mockResolvedValue({});

    renderPage();

    await waitFor(() =>
      expect(screen.getByText(/No persona recorded yet/)).toBeInTheDocument(),
    );
  });
});
