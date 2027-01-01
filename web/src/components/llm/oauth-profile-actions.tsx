"use client";

import * as React from "react";

import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import type { LLMProfile } from "@/lib/types";

export function needsRelogin(profile: LLMProfile) {
  return (
    profile.kind === "oauth" &&
    !!profile.credential_verification_state &&
    profile.credential_verification_state !== "ready"
  );
}

export function ReloginBanner({ profiles }: { profiles: LLMProfile[] }) {
  const stale = profiles.filter(needsRelogin);
  if (!stale.length) return null;
  return (
    <p role="alert" className="text-destructive text-sm">
      Re-login required: {stale.map((profile) => profile.name).join(", ")} - sign in again or revoke the profile.
    </p>
  );
}

export function OAuthProfileActions({ profile, onDone }: { profile: LLMProfile; onDone: () => void }) {
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");
  if (profile.kind !== "oauth") return null;

  async function act(action: "verify" | "revoke") {
    setBusy(true);
    setError("");
    try {
      await api.oauthProfileAction(profile.id, action);
    } catch (cause) {
      setError((cause as Error).message);
    } finally {
      setBusy(false);
      onDone();
    }
  }

  return (
    <span className="flex gap-2">
      <Button variant="outline" size="sm" disabled={busy} onClick={() => void act("verify")}>
        Verify
      </Button>
      <Button variant="outline" size="sm" disabled={busy} onClick={() => void act("revoke")}>
        Revoke
      </Button>
      {error && <span className="text-destructive text-xs">{error}</span>}
    </span>
  );
}
