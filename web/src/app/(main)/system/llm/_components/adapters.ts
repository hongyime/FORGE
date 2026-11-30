import type { CLIDiscovery } from "@/lib/api";

export const REQUIRED_CLI_ADAPTERS = [
  "codex",
  "claude",
  "gemini",
  "opencode",
  "pi",
  "agy",
  "copilot",
  "kiro-cli",
  "arkcli",
] as const;

export type AdapterStatus = "ready" | "needs_probe" | "needs_setup" | "not_adapted" | "not_installed" | "unknown";

export interface AdapterRow {
  name: string;
  status: AdapterStatus;
  grayed: boolean;
  detail?: string;
  discovery?: CLIDiscovery;
}

export type ProfileKind = "http" | "cli";

export interface ProfileKindFields {
  kind: ProfileKind;
  cli_adapter: string;
}

export function profileKindFields(p?: { kind?: string; cli_adapter?: string } | null): ProfileKindFields {
  return p?.kind === "cli" ? { kind: "cli", cli_adapter: p.cli_adapter ?? "" } : { kind: "http", cli_adapter: "" };
}

export interface CliProfileReadiness {
  status: AdapterStatus;
  detail?: string;
}

export type InventoryProfileState = "Active" | "Enrolled" | "Available" | "Not enrolled";

export function inventoryProfileState(
  adapter: string,
  profiles: ReadonlyArray<{ cli_adapter?: string; is_default: boolean }>,
  discovery?: CLIDiscovery,
): InventoryProfileState {
  const profile = profiles.find((p) => p.cli_adapter === adapter);
  if (profile?.is_default) return "Active";
  if (profile) return "Enrolled";
  return discovery?.ready ? "Available" : "Not enrolled";
}

// CLI profiles have no API key, so their card health comes from discovery instead.
export function cliProfileReadiness(
  adapter: string | undefined,
  discovered: CLIDiscovery[] | null | undefined,
  failed = false,
  verified = false,
): CliProfileReadiness {
  if (verified) return { status: "ready" };
  if (failed || !Array.isArray(discovered) || !adapter) return { status: "unknown" };
  const d = discovered.find((x) => x.name === adapter);
  if (!d) return { status: "unknown" };
  return { status: statusOf(d), detail: d.hint || d.remediation || undefined };
}

function statusOf(d: CLIDiscovery): AdapterStatus {
  if (!d.present) return "not_installed";
  if (d.known_adapter && !d.supported && d.hint.includes("version check failed")) return "unknown";
  if (!d.supported) return "not_adapted";
  if (d.needs_probe) return "needs_probe";
  if (d.ready || d.verified) return "ready";
  return "needs_setup";
}

// adapterEnrollAction decides which provider button a discovered adapter shows.
// "enable": installed + supported + a known adapter, not yet a profile.
// "disable": already enrolled as a cli profile.
// "none": not a known/installed/supported adapter (no actionable button).
// Readiness (login/probe) deliberately does NOT gate enrollment -- a flaky probe
// must not block enrolling a CLI that is clearly installed; readiness shows
// separately on the profile card.
export type AdapterAction = "enable" | "disable" | "none";

export function adapterEnrollAction(d: CLIDiscovery | undefined, enrolled: boolean): AdapterAction {
  if (!d?.known_adapter) return "none";
  if (enrolled) return "disable";
  if (d.present && d.supported) return "enable";
  return "none";
}

export function adapterRows(discovered: CLIDiscovery[] | null | undefined, failed = false): AdapterRow[] {
  if (failed || !Array.isArray(discovered)) {
    return REQUIRED_CLI_ADAPTERS.map((name) => ({ name, status: "unknown", grayed: true }));
  }

  const byName = new Map(discovered.map((d) => [d.name, d]));
  const rows: AdapterRow[] = REQUIRED_CLI_ADAPTERS.map((name) => {
    const d = byName.get(name);
    if (!d) return { name, status: "not_installed", grayed: true };
    const status = statusOf(d);
    return {
      name,
      status,
      grayed: status !== "ready",
      detail: d.hint || d.remediation || undefined,
      discovery: d,
    };
  });

  for (const d of discovered) {
    if (rows.some((r) => r.name === d.name) || !d.known_adapter || !d.supported) continue;
    const status = statusOf(d);
    rows.push({
      name: d.name,
      status,
      grayed: status !== "ready",
      detail: d.hint || d.remediation || undefined,
      discovery: d,
    });
  }
  return rows;
}
