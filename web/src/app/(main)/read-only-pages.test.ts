import { describe, expect, it } from "vitest";

import { readFileSync } from "node:fs";

const source = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");

describe("read-only dashboard boundary", () => {
  const pages = [
    ["function/assets/page.tsx", ["assets", "companies"]],
    ["function/findings/page.tsx", ["exportFindings", "findings"]],
    ["function/traffic/page.tsx", ["traffic"]],
    ["system/settings/page.tsx", ["settings"]],
    ["system/llm/page.tsx", ["cliDiscover", "llmPool", "llmProfiles", "useAutomaticLLMCLI"]],
    ["system/notify/page.tsx", ["notifyChannels", "notifyMeta"]],
  ] as const;

  it.each(pages)("keeps %s restricted to view/export API calls", (page, allowedCalls) => {
    const calls = Array.from(
      source(`./${page}`).matchAll(/\bapi\s*\.\s*([A-Za-z_$][\w$]*)\s*\(/g),
      ([, name]) => name,
    ).sort();

    expect(calls).toEqual(allowedCalls);
  });

  it("retains the findings export affordance", () => {
    expect(source("./function/findings/page.tsx")).toMatch(/api\s*\.\s*exportFindings/);
  });
});

describe("dashboard review regressions", () => {
  const dashboard = source("./dashboard/page.tsx");

  it("labels loading, unavailable, and stale poll data", () => {
    expect(dashboard).toContain("type PollState");
    expect(dashboard).toContain('t("dataUnavailable"');
    expect(dashboard).toContain('t("dataStale"');
  });

  it("exposes the token controls as named pressed button groups", () => {
    expect(dashboard).toContain('aria-label={t("tokenSource")}');
    expect(dashboard).toContain('aria-label={t("tokenProfile")}');
    expect(dashboard).toContain('aria-label={t("tokenDateRange")}');
    expect(dashboard).toContain("aria-pressed");
  });
});

describe("login review regressions", () => {
  it("has readable consent copy with the existing rich-text terms placeholder", () => {
    expect(source("../../../messages/en.json")).toMatch(
      /"agree": "I have read and agree to the <terms>Usage Notice and Disclaimer<\/terms>\."/,
    );
    expect(source("../(auth)/login/page.tsx")).toContain('t.rich("login.agree"');
  });

  it("uses the darker Tangerine destructive foreground", () => {
    expect(source("../../styles/presets/tangerine.css")).toContain("--destructive: oklch(0.52 0.245 27.325)");
  });
});
