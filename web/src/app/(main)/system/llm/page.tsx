"use client";

import * as React from "react";

import { OAuthProfileActions, ReloginBanner } from "@/components/llm/oauth-profile-actions";
import { ProviderSignIn } from "@/components/llm/provider-sign-in";
import { PageHeader } from "@/components/page-header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api, type CLIDiscovery } from "@/lib/api";
import type { LLMPoolStatus, LLMProfile } from "@/lib/types";

import { adapterRows, inventoryProfileState } from "./_components/adapters";

const pollIntervalMs = 60_000;

function signedInLabel(discovery?: CLIDiscovery) {
  if (discovery?.ready) return "Signed in";
  if (discovery?.signed_out) return "Signed out";
  return "Unknown";
}

export default function LLMPage() {
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [pool, setPool] = React.useState<LLMPoolStatus | null>(null);
  const [discovered, setDiscovered] = React.useState<CLIDiscovery[] | null>(null);
  const [error, setError] = React.useState("");
  const [discoveryError, setDiscoveryError] = React.useState("");
  const [resetting, setResetting] = React.useState(false);

  const load = React.useCallback(() => {
    void api
      .llmProfiles()
      .then(setProfiles)
      .catch((cause) => setError((cause as Error).message));
    void api
      .llmPool()
      .then(setPool)
      .catch((cause) => setError((cause as Error).message));
    void api
      .cliDiscover()
      .then((result) => {
        setDiscovered(result.discovered);
        setDiscoveryError("");
      })
      .catch((cause) => {
        setDiscovered(null);
        setDiscoveryError((cause as Error).message);
      });
  }, []);

  React.useEffect(() => {
    load();
    const timer = window.setInterval(load, pollIntervalMs);
    return () => window.clearInterval(timer);
  }, [load]);

  const poolMembers = React.useMemo(() => new Map(pool?.chain.map((member) => [member.profile_id, member])), [pool]);
  const rows = React.useMemo(() => adapterRows(discovered, !!discoveryError), [discovered, discoveryError]);

  async function useAutomaticCLI() {
    if (resetting) return;
    setResetting(true);
    try {
      // biome-ignore lint/correctness/useHookAtTopLevel: this is an API method, not a React hook.
      setPool(await api.useAutomaticLLMCLI());
      load();
    } catch (cause) {
      setError((cause as Error).message);
    } finally {
      setResetting(false);
    }
  }

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <PageHeader title="LLM providers" description="Provider inventory and automatic host CLI selection" />
      {error && (
        <p role="alert" className="text-destructive text-sm">
          Unable to load LLM state: {error}
        </p>
      )}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">Subscription sign-in</CardTitle>
        </CardHeader>
        <CardContent>
          <ProviderSignIn onSignedIn={load} />
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle className="text-base">Pool status</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-wrap items-center gap-2">
          Failover: <Badge variant="outline">{pool?.enabled ? "Enabled" : "Disabled"}</Badge>
          <Badge variant="outline">{pool?.host_cli_selection === "manual" ? "Manually pinned" : "Automatic CLI"}</Badge>
          {pool?.host_cli_selection === "manual" && (
            <Button variant="outline" size="sm" onClick={useAutomaticCLI} disabled={resetting}>
              {resetting ? "Restoring..." : "Use automatic CLI"}
            </Button>
          )}
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle className="text-base">Host CLI inventory</CardTitle>
        </CardHeader>
        <CardContent className="p-0">
          {discoveryError && (
            <p role="alert" className="px-6 py-3 text-destructive text-sm">
              CLI discovery is unavailable: {discoveryError}
            </p>
          )}
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>CLI</TableHead>
                <TableHead>Installed</TableHead>
                <TableHead>Adapter</TableHead>
                <TableHead>Signed in</TableHead>
                <TableHead>Profile</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((row) => (
                <TableRow key={row.name}>
                  <TableCell className="font-medium">{row.name}</TableCell>
                  <TableCell>{row.discovery?.present ? "Installed" : "Not installed"}</TableCell>
                  <TableCell>{row.discovery?.supported ? "Supported" : "Unavailable"}</TableCell>
                  <TableCell>{signedInLabel(row.discovery)}</TableCell>
                  <TableCell>{inventoryProfileState(row.name, profiles, row.discovery)}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
      <ReloginBanner profiles={profiles} />
      <Card>
        <CardContent className="p-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead>
                <TableHead>Model</TableHead>
                <TableHead>Type</TableHead>
                <TableHead>State</TableHead>
                <TableHead>Priority</TableHead>
                <TableHead>OAuth</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {profiles.map((profile) => (
                <TableRow key={profile.id}>
                  <TableCell className="font-medium">
                    {profile.name}
                    {profile.is_default ? " (active)" : ""}
                  </TableCell>
                  <TableCell className="font-mono text-xs">{profile.model}</TableCell>
                  <TableCell>{profile.kind || "http"}</TableCell>
                  <TableCell>
                    <Badge variant="outline">{poolMembers.get(profile.id)?.state ?? "unknown"}</Badge>
                  </TableCell>
                  <TableCell>{profile.priority}</TableCell>
                  <TableCell>
                    <OAuthProfileActions profile={profile} onDone={load} />
                  </TableCell>
                </TableRow>
              ))}
              {!profiles.length && (
                <TableRow>
                  <TableCell colSpan={6} className="py-10 text-center text-muted-foreground">
                    No LLM profiles configured.
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}
