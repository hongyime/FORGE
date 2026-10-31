import "@testing-library/jest-dom/vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { NextIntlClientProvider } from "next-intl";
import { toast } from "sonner";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import messages from "@/../messages/en.json";
import { api } from "@/lib/api";
import type { MCPServer } from "@/lib/types";

import MCPPage from "./page";

vi.mock("@/lib/api", () => ({
  api: {
    agents: vi.fn(),
    mcpServers: vi.fn(),
    resourceVisibility: vi.fn(),
    saveMcpServer: vi.fn(),
    refreshMcpServer: vi.fn(),
  },
}));

vi.mock("sonner", () => ({
  toast: { success: vi.fn(), error: vi.fn() },
}));

const server: MCPServer = {
  id: 1,
  name: "Demo",
  transport: "stdio",
  command: "npx",
  args: [],
  env: {},
  enabled: true,
  status: "error",
  status_message: "connection refused",
};

function renderPage() {
  return render(
    <NextIntlClientProvider locale="en" messages={messages}>
      <MCPPage />
    </NextIntlClientProvider>,
  );
}

describe("MCP page user flows", () => {
  beforeEach(() => {
    vi.mocked(api.agents).mockResolvedValue([]);
    vi.mocked(api.mcpServers).mockResolvedValue([]);
    vi.mocked(api.resourceVisibility).mockResolvedValue([]);
    vi.mocked(api.saveMcpServer).mockResolvedValue({ id: 7 });
    vi.mocked(api.refreshMcpServer).mockResolvedValue([
      { name: "read_file", description: "" },
      { name: "write_file", description: "" },
    ]);
  });

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it("discovers tools after adding a server and reports the verification result", async () => {
    renderPage();

    fireEvent.click(await screen.findByRole("button", { name: "Add MCP" }));
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "demo" } });
    fireEvent.change(screen.getByLabelText("Command"), { target: { value: "npx" } });
    fireEvent.click(screen.getByRole("button", { name: "Add" }));

    await waitFor(() =>
      expect(api.saveMcpServer).toHaveBeenCalledWith(
        expect.objectContaining({ name: "demo", command: "npx", enabled: true }),
      ),
    );
    await waitFor(() => expect(api.refreshMcpServer).toHaveBeenCalledWith(7));
    await waitFor(() => expect(toast.success).toHaveBeenCalledWith("Discovered 2 tools"));
    expect(toast.success).toHaveBeenCalledWith("MCP server added");
    expect(vi.mocked(api.mcpServers).mock.calls.length).toBeGreaterThanOrEqual(2);
  });

  it("keeps the UI stable and names the discovery error when refresh fails", async () => {
    vi.mocked(api.refreshMcpServer).mockRejectedValue(new Error("boom"));
    renderPage();

    fireEvent.click(await screen.findByRole("button", { name: "Add MCP" }));
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "demo" } });
    fireEvent.change(screen.getByLabelText("Command"), { target: { value: "npx" } });
    fireEvent.click(screen.getByRole("button", { name: "Add" }));

    await waitFor(() => expect(toast.error).toHaveBeenCalledWith("Refresh failed: boom"));
    expect(screen.getByText("MCP")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Add MCP" })).toBeInTheDocument();
  });

  it("reports the discovered tool count when retrying a failed server", async () => {
    vi.mocked(api.mcpServers).mockResolvedValue([server]);
    vi.mocked(api.refreshMcpServer).mockResolvedValue([{ name: "read_file", description: "" }]);
    renderPage();

    fireEvent.click(await screen.findByRole("button", { name: "Retry" }));

    await waitFor(() => expect(api.refreshMcpServer).toHaveBeenCalledWith(1));
    await waitFor(() => expect(toast.success).toHaveBeenCalledWith("Discovered 1 tools"));
  });

  it("confirms enabling and disabling a server with a toast", async () => {
    vi.mocked(api.mcpServers).mockResolvedValue([server]);
    renderPage();

    fireEvent.click(await screen.findByRole("switch", { name: "Enable" }));

    await waitFor(() =>
      expect(api.saveMcpServer).toHaveBeenCalledWith(expect.objectContaining({ id: 1, enabled: false })),
    );
    await waitFor(() => expect(toast.success).toHaveBeenCalledWith("Disabled: Demo"));
    expect(vi.mocked(api.mcpServers).mock.calls.length).toBeGreaterThanOrEqual(2);
  });
});
