import "@testing-library/jest-dom/vitest";
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { SeverityChip } from "./severity-chip";

describe("SeverityChip", () => {
  it("renders each severity with its own class and merged overrides", () => {
    for (const severity of ["critical", "high", "medium", "low", "info"] as const) {
      const { unmount } = render(<SeverityChip severity={severity} />);
      const chip = screen.getByText(severity);
      expect(chip).toBeInTheDocument();
      expect(chip.className).toContain(`text-sev-${severity}`);
      unmount();
    }
    render(<SeverityChip severity="critical" className="ml-2" />);
    expect(screen.getByText("critical").className).toContain("ml-2");
  });
});
