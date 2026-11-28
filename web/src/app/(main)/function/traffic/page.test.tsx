import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { NextIntlClientProvider } from "next-intl";
import { afterEach, describe, expect, it, vi } from "vitest";

import messages from "@/../messages/en.json";
import { api } from "@/lib/api";

import TrafficPage from "./page";

vi.mock("@/lib/api", () => ({
  api: {
    traffic: vi.fn(),
  },
}));

function renderPage() {
  return render(
    <NextIntlClientProvider locale="en" messages={messages}>
      <TrafficPage />
    </NextIntlClientProvider>,
  );
}

describe("TrafficPage", () => {
  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it("does not present the stopped fallback when initial traffic fetch fails", async () => {
    vi.mocked(api.traffic).mockRejectedValue(new Error("failed to fetch traffic"));

    renderPage();

    expect(await screen.findByRole("alert")).toHaveTextContent("Unable to load traffic: failed to fetch traffic");
    expect(screen.queryByText(/Stopped/)).not.toBeInTheDocument();
    expect(screen.queryByText(/recorded exchanges/)).not.toBeInTheDocument();
    expect(api.traffic).toHaveBeenCalledWith(0, 100);
  });

  it("preserves authoritative stopped state for a successful empty response", async () => {
    vi.mocked(api.traffic).mockResolvedValue({
      enabled: false,
      count: 0,
      exchanges: [],
    });

    renderPage();

    expect(await screen.findByText("Stopped . 0 recorded exchanges")).toBeInTheDocument();
    expect(screen.getByText("No matching traffic.")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(api.traffic).toHaveBeenCalledWith(0, 100);
  });
});
