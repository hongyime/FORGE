import "@testing-library/jest-dom/vitest";
import { render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { http } from "@/lib/api";

import { CaseTab } from "./case-tab";

vi.mock("@/lib/mock/enabled", () => ({ MOCK: false }));
vi.mock("@/lib/api", () => ({ http: vi.fn() }));

describe("CaseTab", () => {
  beforeEach(() => {
    vi.mocked(http).mockImplementation((path: string) => {
      if (path.includes("/case")) {
        return Promise.resolve({
          task_id: "task one",
          notes: "",
          timeline: [],
          has_more: false,
          pivots: [],
          iocs: { domains: [], ips: [], hashes: [] },
          evidence: { files: [], total_bytes: 0, activity_count: 0 },
        });
      }
      return Promise.resolve({ nodes: [], edges: [], truncated: false });
    });
  });

  it("links the evidence ZIP download to the authenticated task export endpoint", async () => {
    render(<CaseTab taskId="task one" />);

    expect(await screen.findByRole("link", { name: "Download evidence ZIP" })).toHaveAttribute(
      "href",
      "/api/tasks/task%20one/evidence/export",
    );
  });
});
