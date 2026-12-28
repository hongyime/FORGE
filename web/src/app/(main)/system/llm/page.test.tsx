import "@testing-library/jest-dom/vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

const { oauthProfileAction } = vi.hoisted(() => ({
  oauthProfileAction: vi.fn().mockResolvedValue({ state: "unbound" }),
}));

vi.mock("@/lib/api", () => ({
  api: {
    llmProfiles: vi.fn().mockResolvedValue([
      {
        id: "7",
        name: "codex-main",
        format: "openai",
        model: "gpt-5",
        kind: "oauth",
        credential_verification_state: "expired",
        rate_per_second: 0,
        rate_per_minute: 0,
        is_default: true,
        priority: 1,
      },
      {
        id: "8",
        name: "plain-key",
        format: "openai",
        model: "gpt-5",
        kind: "http",
        rate_per_second: 0,
        rate_per_minute: 0,
        is_default: false,
        priority: 2,
      },
    ]),
    llmPool: vi.fn().mockResolvedValue({ enabled: true, host_cli_selection: "automatic", chain: [] }),
    cliDiscover: vi.fn().mockResolvedValue({ discovered: [] }),
    oauthProfileAction,
    oauthLogin: vi.fn(),
    useAutomaticLLMCLI: vi.fn(),
  },
}));

import LLMPage from "./page";

describe("LLM providers page OAuth actions", () => {
  it("banners expired OAuth profiles and wires Verify/Revoke only for them", async () => {
    render(<LLMPage />);

    expect(await screen.findByText(/Re-login required: codex-main/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Verify" })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Revoke" }));
    await waitFor(() => expect(oauthProfileAction).toHaveBeenCalledWith("7", "revoke"));
  });
});
