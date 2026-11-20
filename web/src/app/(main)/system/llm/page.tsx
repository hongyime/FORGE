"use client";

import * as React from "react";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { LLMPoolStatus, LLMProfile } from "@/lib/types";

export default function LLMPage() {
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [pool, setPool] = React.useState<LLMPoolStatus | null>(null);
  const [error, setError] = React.useState("");
  React.useEffect(() => {
    Promise.all([api.llmProfiles(), api.llmPool()])
      .then(([list, status]) => {
        setProfiles(list);
        setPool(status);
      })
      .catch((cause) => setError((cause as Error).message));
  }, []);
  const poolMembers = React.useMemo(() => new Map(pool?.chain.map((member) => [member.profile_id, member])), [pool]);

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="font-semibold text-xl tracking-tight">LLM providers</h1>
        <p className="text-muted-foreground text-sm">Read-only provider and pool inventory</p>
      </div>
      {error && (
        <p role="alert" className="text-destructive text-sm">
          Unable to load LLM profiles: {error}
        </p>
      )}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">Pool status</CardTitle>
        </CardHeader>
        <CardContent>
          Failover: <Badge variant="outline">{pool?.enabled ? "Enabled" : "Disabled"}</Badge>
          {pool?.chain.length ? (
            <span className="ml-2 text-muted-foreground">{pool.chain.length} profiles in the chain</span>
          ) : null}
        </CardContent>
      </Card>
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
                </TableRow>
              ))}
              {!profiles.length && (
                <TableRow>
                  <TableCell colSpan={5} className="py-10 text-center text-muted-foreground">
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
