import "@testing-library/jest-dom/vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { api } from "@/lib/api";

import MCPPage from "./page";

vi.mock("@/lib/api", () => ({ api: { mcpServers: vi.fn() } }));

describe("MCP page", () => {
  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it("shows the inventory without dashboard mutation controls", async () => {
    vi.mocked(api.mcpServers).mockResolvedValue([
      { id: 1, name: "demo", transport: "stdio", args: [], env: {}, enabled: true, status: "unknown" },
    ]);

    render(<MCPPage />);

    expect(await screen.findByText("demo")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /add|edit|delete|retry/i })).not.toBeInTheDocument();
    expect(api.mcpServers).toHaveBeenCalledOnce();
  });
});
