import { describe, expect, it } from "vitest";

import type { CLIDiscovery } from "@/lib/api";

import {
  adapterEnrollAction,
  adapterRows,
  cliProfileReadiness,
  inventoryProfileState,
  profileKindFields,
  REQUIRED_CLI_ADAPTERS,
} from "./adapters";

function discovery(name: string, overrides: Partial<CLIDiscovery> = {}): CLIDiscovery {
  return {
    name,
    path: `/usr/local/bin/${name}`,
    known_adapter: true,
    present: true,
    supported: true,
    configured: true,
    verified: true,
    needs_probe: false,
    ready: true,
    signed_out: false,
    version: `${name} 1.0.0`,
    hint: "",
    ...overrides,
  };
}

describe("adapterRows", () => {
  it("groups every required adapter in order, adding supported discoveries only", () => {
    const rows = adapterRows([
      discovery("arkcli", { supported: false, verified: false, ready: false, hint: "not adapted" }),
      discovery("codex"),
      discovery("cursor-agent"),
      discovery("gh", { supported: false, known_adapter: false }),
    ]);

    expect(rows.map((r) => r.name)).toEqual([...REQUIRED_CLI_ADAPTERS, "cursor-agent"]);
  });

  it("marks every missing required adapter as a grayed not-installed card", () => {
    const rows = adapterRows([discovery("codex")]);

    expect(rows.find((r) => r.name === "claude")).toMatchObject({
      status: "not_installed",
      grayed: true,
    });
    expect(rows.find((r) => r.name === "codex")).toMatchObject({ status: "ready", grayed: false });
  });

  it("grays needs-probe, unsupported, and unconfigured adapters", () => {
    const rows = adapterRows([
      discovery("agy", { verified: false, ready: false, needs_probe: true, remediation: "run agy login" }),
      discovery("arkcli", { supported: false, verified: false, ready: false, hint: "use an HTTP profile" }),
      discovery("pi", { configured: false, verified: false, ready: false, hint: "" }),
    ]);

    expect(rows.find((r) => r.name === "agy")).toMatchObject({
      status: "needs_probe",
      grayed: true,
      detail: "run agy login",
    });
    expect(rows.find((r) => r.name === "arkcli")).toMatchObject({
      status: "not_adapted",
      grayed: true,
      detail: "use an HTTP profile",
    });
    expect(rows.find((r) => r.name === "pi")).toMatchObject({ status: "needs_setup", grayed: true });
  });

  it("falls back to unknown grayed cards when discovery failed or is absent", () => {
    for (const rows of [adapterRows(null), adapterRows([discovery("codex")], true)]) {
      expect(rows).toHaveLength(REQUIRED_CLI_ADAPTERS.length);
      expect(rows.every((r) => r.status === "unknown" && r.grayed)).toBe(true);
    }
  });
});

describe("inventoryProfileState", () => {
  it("labels active, enrolled, available, and absent adapters", () => {
    expect(inventoryProfileState("codex", [{ cli_adapter: "codex", is_default: true }])).toBe("Active");
    expect(inventoryProfileState("claude", [{ cli_adapter: "claude", is_default: false }])).toBe("Enrolled");
    expect(inventoryProfileState("agy", [], discovery("agy", { ready: true }))).toBe("Available");
    expect(inventoryProfileState("kiro-cli", [])).toBe("Not enrolled");
  });
});

describe("profileKindFields", () => {
  it("round-trips kind and cli_adapter into the save payload", () => {
    expect(profileKindFields({ kind: "cli", cli_adapter: "codex" })).toEqual({
      kind: "cli",
      cli_adapter: "codex",
    });
  });

  it("coerces empty and non-CLI kinds to an HTTP profile with no adapter", () => {
    expect(profileKindFields({ kind: "", cli_adapter: "codex" })).toEqual({ kind: "http", cli_adapter: "" });
    expect(profileKindFields({ kind: "http" })).toEqual({ kind: "http", cli_adapter: "" });
    expect(profileKindFields(null)).toEqual({ kind: "http", cli_adapter: "" });
  });
});

describe("cliProfileReadiness", () => {
  it("maps a CLI profile to discovery readiness", () => {
    expect(cliProfileReadiness("codex", [discovery("codex")])).toMatchObject({ status: "ready" });
    expect(
      cliProfileReadiness("codex", [
        discovery("codex", {
          needs_probe: true,
          verified: false,
          ready: false,
          remediation: "run codex login",
        }),
      ]),
    ).toEqual({ status: "needs_probe", detail: "run codex login" });
  });

  it("returns unknown when discovery failed or the adapter is absent", () => {
    expect(cliProfileReadiness("codex", null).status).toBe("unknown");
    expect(cliProfileReadiness("codex", [discovery("codex")], true).status).toBe("unknown");
    expect(cliProfileReadiness("codex", [discovery("claude")]).status).toBe("unknown");
    expect(cliProfileReadiness("", [discovery("codex")]).status).toBe("unknown");
  });

  it("keeps an explicitly verified profile ready when discovery is transiently unavailable", () => {
    expect(
      cliProfileReadiness("agy", [discovery("agy", { supported: false, hint: "version check failed" })], false, true),
    ).toMatchObject({
      status: "ready",
    });
  });
});

describe("transient discovery failures", () => {
  it("does not call a known adapter unadapted when its version command failed", () => {
    expect(
      adapterRows([discovery("agy", { supported: false, hint: "version check failed (server log has details)" })]).find(
        (r) => r.name === "agy",
      ),
    ).toMatchObject({
      status: "unknown",
    });
  });
});

describe("adapterEnrollAction", () => {
  it("offers enable for an installed, supported, known adapter that is not enrolled", () => {
    expect(adapterEnrollAction(discovery("agy"), false)).toBe("enable");
    // readiness does not gate: a needs-probe adapter is still enrollable
    expect(adapterEnrollAction(discovery("agy", { verified: false, ready: false, needs_probe: true }), false)).toBe(
      "enable",
    );
  });

  it("offers disable once the adapter is enrolled as a profile", () => {
    expect(adapterEnrollAction(discovery("agy"), true)).toBe("disable");
  });

  it("offers nothing for unknown, missing, or unadapted adapters", () => {
    expect(adapterEnrollAction(undefined, false)).toBe("none");
    expect(adapterEnrollAction(discovery("gh", { known_adapter: false }), false)).toBe("none");
    expect(adapterEnrollAction(discovery("gemini", { present: false }), false)).toBe("none");
    expect(adapterEnrollAction(discovery("arkcli", { supported: false }), false)).toBe("none");
  });
});
